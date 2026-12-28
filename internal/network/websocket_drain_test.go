package network

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/netdefense-io/ndagent/internal/config"
	"github.com/netdefense-io/ndagent/internal/signing"
	"github.com/netdefense-io/ndagent/internal/state"
	"github.com/netdefense-io/ndagent/internal/taskstore"
	"github.com/netdefense-io/ndagent/internal/testbroker"
)

// drainLifecycle is what the real tasks.LifecycleFor says about the types these
// tests use (the tasks package cannot be imported from here).
func drainLifecycle(taskType string) taskstore.Lifecycle {
	switch taskType {
	case TaskTypeFirmwareUpgrade, TaskTypeReboot:
		return taskstore.LifecycleRestartCompletes
	default:
		return taskstore.LifecycleSynchronous
	}
}

// newDrainClient builds a WebSocketClient that connects to b with an in-memory
// task store, and points the drain at an empty pending-results directory.
func newDrainClient(t *testing.T, b *testbroker.Broker) (*WebSocketClient, *taskstore.Store) {
	t.Helper()

	store, err := taskstore.OpenInMemory()
	if err != nil {
		t.Fatalf("OpenInMemory: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	_, priv, err := signing.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	stateStore, err := state.New(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}

	prev := drainPendingResultsDir
	drainPendingResultsDir = t.TempDir()
	t.Cleanup(func() { drainPendingResultsDir = prev })

	cfg := &config.Config{
		ServerURIWS:   b.URL(),
		DeviceUUID:    "3a1e88a3-0000-4000-8000-0000000000aa",
		Token:         "00000000-0000-4000-8000-000000000000",
		DevicePrivKey: base64.StdEncoding.EncodeToString(signing.SeedFromPrivateKey(priv)),
	}
	return NewWebSocketClient(cfg, stateStore, store, drainLifecycle, b.NDMKeys()), store
}

// connectOnce runs one connection in the background until it ends. wait blocks
// until it has.
func connectOnce(t *testing.T, w *WebSocketClient) (cancel func(), wait func()) {
	t.Helper()
	ctx, cancelCtx := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = w.connect(ctx)
	}()
	t.Cleanup(func() {
		cancelCtx()
		<-done
	})
	return cancelCtx, func() { <-done }
}

// statusOf describes where a task stands: its status, and for a terminal row
// whether it has been delivered.
func statusOf(t *testing.T, s *taskstore.Store, id string) string {
	t.Helper()
	rec, found, err := s.Get(id)
	if err != nil || !found {
		t.Fatalf("read row %s: found=%v err=%v", id, found, err)
	}
	switch {
	case rec.Status == taskstore.StatusInProgress:
		return rec.Status
	case rec.Delivered:
		return rec.Status + " (delivered)"
	default:
		return rec.Status + " (undelivered)"
	}
}

// A reconnect while the firmware update is still running. The reconciler's hook
// defers (it does nothing), and the drain that follows in the same connect must
// not close the row and tell the broker the task finished.
func TestConnect_FirmwareRowSurvivesTheDrainWhileTheHookDefers(t *testing.T) {
	b := testbroker.New(t)
	w, store := newDrainClient(t, b)

	_ = store.Begin("101", TaskTypeFirmwareUpgrade, taskstore.LifecycleRestartCompletes)
	_ = store.Begin("102", TaskTypeReboot, taskstore.LifecycleRestartCompletes)

	var hookCalls atomic.Int32
	w.SetPreDrainHook(func(ctx context.Context) { hookCalls.Add(1) })

	connectOnce(t, w)
	b.WaitForHeartbeats(1, 5*time.Second)

	got := b.TaskResponses()
	if len(got) != 1 || got[0].TaskID != 102 || got[0].Status != "COMPLETED" || got[0].Message != "Device returned after restart" {
		t.Fatalf("task responses = %+v, want only 102 COMPLETED \"Device returned after restart\"", got)
	}
	if s := statusOf(t, store, "101"); s != taskstore.StatusInProgress {
		t.Fatalf("firmware row is %q, want IN_PROGRESS", s)
	}
	if hookCalls.Load() != 1 {
		t.Fatalf("hook ran %d times, want 1", hookCalls.Load())
	}
}

// A reconnect runs the whole sequence again: still nothing for the firmware
// row, and nothing is delivered twice.
func TestConnect_ReconnectRunsTheHookAgainAndDoesNotResend(t *testing.T) {
	b := testbroker.New(t)
	w, store := newDrainClient(t, b)

	_ = store.Begin("101", TaskTypeFirmwareUpgrade, taskstore.LifecycleRestartCompletes)
	_ = store.Begin("102", TaskTypeReboot, taskstore.LifecycleRestartCompletes)

	var hookCalls atomic.Int32
	w.SetPreDrainHook(func(ctx context.Context) { hookCalls.Add(1) })

	_, wait := connectOnce(t, w)
	b.WaitForHeartbeats(1, 5*time.Second)
	b.Drop()
	wait()

	connectOnce(t, w)
	b.WaitForHeartbeats(2, 5*time.Second)

	if got := b.TaskResponses(); len(got) != 1 {
		t.Fatalf("task responses after the reconnect = %+v, want the single one from the first connect", got)
	}
	if s := statusOf(t, store, "101"); s != taskstore.StatusInProgress {
		t.Fatalf("firmware row is %q after the reconnect, want IN_PROGRESS", s)
	}
	if hookCalls.Load() != 2 {
		t.Fatalf("hook ran %d times over two connects, want 2", hookCalls.Load())
	}
}

// A task whose handler is running is not the drain's to close, and one whose
// handler is gone still is.
func TestConnect_DrainLeavesLiveRowsAndClosesDeadOnes(t *testing.T) {
	b := testbroker.New(t)
	w, store := newDrainClient(t, b)

	started := make(chan struct{})
	release := make(chan struct{})
	w.dispatcher.RegisterHandler(TaskTypePing, func(ctx context.Context, ws *WebSocketClient, cmd Command) error {
		close(started)
		<-release
		return nil
	})
	go w.dispatcher.dispatchCommand(context.Background(), w, Command{TaskID: "103", TaskType: TaskTypePing})
	<-started
	defer close(release)
	_ = store.Begin("104", TaskTypeSync, taskstore.LifecycleSynchronous)

	connectOnce(t, w)
	b.WaitForHeartbeats(1, 5*time.Second)

	got := b.TaskResponses()
	if len(got) != 1 || got[0].TaskID != 104 || got[0].Status != "FAILED" || got[0].Message != "agent restarted mid-task" {
		t.Fatalf("task responses = %+v, want only 104 FAILED \"agent restarted mid-task\"", got)
	}
	rows, err := store.InProgressByType(TaskTypePing)
	if err != nil || len(rows) != 1 || rows[0].TaskID != "103" {
		t.Fatalf("the live PING row must stay IN_PROGRESS: rows=%+v err=%v", rows, err)
	}
}

// The reconciler's hook resolves a row through the client; the drain that runs
// right after must not send it a second time.
func TestConnect_RowResolvedByTheHookIsSentOnce(t *testing.T) {
	b := testbroker.New(t)
	w, store := newDrainClient(t, b)

	_ = store.Begin("101", TaskTypeFirmwareUpgrade, taskstore.LifecycleRestartCompletes)
	w.SetPreDrainHook(func(ctx context.Context) {
		won, err := w.CompleteInProgressTask("101", TaskStatusCompleted, "reconciled")
		if !won || err != nil {
			t.Errorf("CompleteInProgressTask from the hook: won=%v err=%v", won, err)
		}
	})

	connectOnce(t, w)
	b.WaitForHeartbeats(1, 5*time.Second)

	got := b.TaskResponses()
	if len(got) != 1 || got[0].TaskID != 101 || got[0].Status != "COMPLETED" || got[0].Message != "reconciled" {
		t.Fatalf("task responses = %+v, want exactly one 101 COMPLETED \"reconciled\"", got)
	}
	if s := statusOf(t, store, "101"); s != "COMPLETED (delivered)" {
		t.Fatalf("row is %q, want COMPLETED (delivered)", s)
	}
}

func TestCompleteInProgressTask_ResolvesOnceAndSendsOnce(t *testing.T) {
	b := testbroker.New(t)
	w, store := newDrainClient(t, b)
	_ = store.Begin("101", TaskTypeFirmwareUpgrade, taskstore.LifecycleRestartCompletes)

	connectOnce(t, w)
	b.WaitForHeartbeats(1, 5*time.Second)

	won, err := w.CompleteInProgressTask("101", TaskStatusCompleted, "first")
	if !won || err != nil {
		t.Fatalf("first call: won=%v err=%v", won, err)
	}
	won, err = w.CompleteInProgressTask("101", TaskStatusFailed, "second")
	if won || err != nil {
		t.Fatalf("second call: won=%v err=%v, want false,nil", won, err)
	}

	b.WaitFor("the response", 5*time.Second, func() bool { return len(b.TaskResponses()) >= 1 })
	got := b.TaskResponses()
	if len(got) != 1 || got[0].Status != "COMPLETED" || got[0].Message != "first" {
		t.Fatalf("task responses = %+v, want exactly one 101 COMPLETED \"first\"", got)
	}
}

// The handler that owns a task records its outcome with SendTaskResponse; a
// reconciler that lost the race must neither overwrite it nor send anything.
func TestCompleteInProgressTask_DoesNotOverwriteTheHandlersOutcome(t *testing.T) {
	b := testbroker.New(t)
	w, store := newDrainClient(t, b)
	_ = store.Begin("105", TaskTypeFirmwareUpgrade, taskstore.LifecycleRestartCompletes)

	connectOnce(t, w)
	b.WaitForHeartbeats(1, 5*time.Second)

	if err := w.SendTaskResponse("105", TaskStatusCompleted, "handler outcome", nil); err != nil {
		t.Fatalf("SendTaskResponse: %v", err)
	}
	won, err := w.CompleteInProgressTask("105", TaskStatusFailed, "reconciler outcome")
	if won || err != nil {
		t.Fatalf("CompleteInProgressTask: won=%v err=%v, want false,nil", won, err)
	}

	b.WaitFor("the handler's response", 5*time.Second, func() bool { return len(b.TaskResponses()) >= 1 })
	time.Sleep(50 * time.Millisecond)
	got := b.TaskResponses()
	if len(got) != 1 || got[0].Message != "handler outcome" {
		t.Fatalf("task responses = %+v, want only the handler's", got)
	}
}

// CompleteInProgressTask has written the outcome itself (a compare-and-set), so
// the send it makes must not write the row again: whatever another writer put
// there in between would be replaced. The positive control shows the test can see
// a write.
func TestSendTaskResponse_WithoutRecordLeavesTheRowAlone(t *testing.T) {
	b := testbroker.New(t)
	w, store := newDrainClient(t, b)
	_ = store.Begin("108", TaskTypeFirmwareUpgrade, taskstore.LifecycleRestartCompletes)
	if err := store.Complete("108", taskstore.StatusFailed, "another writer's outcome", nil); err != nil {
		t.Fatalf("Complete: %v", err)
	}

	// Not connected: the frame is not sent (errNotAuthenticated), which is after the
	// point where a record would have been written.
	if err := w.sendTaskResponse("108", TaskStatusCompleted, "the reconciler's", nil, false); !errors.Is(err, errNotAuthenticated) {
		t.Fatalf("sendTaskResponse: %v, want errNotAuthenticated", err)
	}
	if rec, _, _ := store.Get("108"); rec.Status != taskstore.StatusFailed || rec.Message != "another writer's outcome" {
		t.Fatalf("row = %s %q after a send that must not record, want the other writer's outcome untouched", rec.Status, rec.Message)
	}

	if err := w.sendTaskResponse("108", TaskStatusCompleted, "the handler's", nil, true); !errors.Is(err, errNotAuthenticated) {
		t.Fatalf("sendTaskResponse: %v, want errNotAuthenticated", err)
	}
	if rec, _, _ := store.Get("108"); rec.Status != taskstore.StatusCompleted || rec.Message != "the handler's" {
		t.Fatalf("row = %s %q after a send that records, want the handler's outcome", rec.Status, rec.Message)
	}
}

// With the socket down the outcome is still recorded, the caller is told it
// was not delivered, and the next connect replays it exactly once.
func TestCompleteInProgressTask_SocketDownIsReplayedOnTheNextConnect(t *testing.T) {
	b := testbroker.New(t)
	w, store := newDrainClient(t, b)
	_ = store.Begin("101", TaskTypeFirmwareUpgrade, taskstore.LifecycleRestartCompletes)

	won, err := w.CompleteInProgressTask("101", TaskStatusCompleted, "while offline")
	if !won || err == nil {
		t.Fatalf("offline call: won=%v err=%v, want true and a delivery error", won, err)
	}
	if s := statusOf(t, store, "101"); s != "COMPLETED (undelivered)" {
		t.Fatalf("row is %q, want COMPLETED (undelivered)", s)
	}

	_, wait := connectOnce(t, w)
	b.WaitForHeartbeats(1, 5*time.Second)
	b.Drop()
	wait()
	connectOnce(t, w)
	b.WaitForHeartbeats(2, 5*time.Second)

	got := b.TaskResponses()
	if len(got) != 1 || got[0].TaskID != 101 || got[0].Message != "while offline" {
		t.Fatalf("task responses over two connects = %+v, want the one replay", got)
	}
}

// The drain replays whatever is terminal and undelivered; CompleteInProgressTask
// makes a row terminal and sends it. Run together, each row must still be sent
// exactly once.
func TestCompleteInProgressTask_ConcurrentWithTheDrainSendsEachRowOnce(t *testing.T) {
	b := testbroker.New(t)
	w, store := newDrainClient(t, b)

	const rows = 40
	for i := 0; i < rows; i++ {
		_ = store.Begin(fmt.Sprintf("%d", 200+i), TaskTypeFirmwareUpgrade, taskstore.LifecycleRestartCompletes)
	}

	connectOnce(t, w)
	b.WaitForHeartbeats(1, 5*time.Second)

	var wg sync.WaitGroup
	for i := 0; i < rows; i++ {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			_, _ = w.CompleteInProgressTask(id, TaskStatusCompleted, "done")
		}(fmt.Sprintf("%d", 200+i))
	}
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.reconcileAndDrain(context.Background())
		}()
	}
	wg.Wait()

	b.WaitFor("every row to be delivered", 10*time.Second, func() bool { return len(b.TaskResponses()) >= rows })
	time.Sleep(100 * time.Millisecond)
	seen := map[int64]int{}
	for _, r := range b.TaskResponses() {
		seen[r.TaskID]++
	}
	if len(seen) != rows {
		t.Fatalf("%d distinct tasks answered, want %d", len(seen), rows)
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("task %d answered %d times, want once", id, n)
		}
	}
}

// The broker reads the first frame of a connection as the authentication
// message, so a task response written before that exchange is finished is lost
// and, on the real broker, refused. The response is recorded and left for the
// drain that follows authentication.
func TestSendTaskResponse_IsRecordedButNotWrittenBeforeAuthentication(t *testing.T) {
	b := testbroker.New(t)
	w, store := newDrainClient(t, b)
	_ = store.Begin("101", TaskTypeFirmwareUpgrade, taskstore.LifecycleRestartCompletes)

	conn, _, err := websocket.DefaultDialer.Dial(b.URL(), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	w.mu.Lock()
	w.conn = conn // dialled, not authenticated
	w.mu.Unlock()

	if err := w.SendTaskResponse("101", TaskStatusCompleted, "too early", nil); !errors.Is(err, errNotAuthenticated) {
		t.Fatalf("SendTaskResponse before authentication returned %v, want errNotAuthenticated", err)
	}
	if s := statusOf(t, store, "101"); s != "COMPLETED (undelivered)" {
		t.Fatalf("row is %q, want COMPLETED (undelivered): the outcome must be recorded for the drain", s)
	}

	// Authenticate for real, then the same call writes the frame.
	if err := conn.WriteJSON(map[string]string{"type": "authentication"}); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	if _, _, err := conn.ReadMessage(); err != nil {
		t.Fatalf("read auth reply: %v", err)
	}
	w.mu.Lock()
	w.authenticated = true
	w.mu.Unlock()

	if err := w.SendTaskResponse("101", TaskStatusCompleted, "on time", nil); err != nil {
		t.Fatalf("SendTaskResponse after authentication: %v", err)
	}
	b.WaitFor("the response", 5*time.Second, func() bool { return len(b.TaskResponses()) >= 1 })
	if got := b.TaskResponses(); len(got) != 1 || got[0].Message != "on time" {
		t.Fatalf("task responses = %+v, want the single one sent after authentication", got)
	}
}

// The dispatch envelope's signed expiry is NDManager's deadline for the task, and
// a handler whose work outlives it needs to know what it is.
func TestReceiveCommands_CarriesTheSignedExpiryToTheHandler(t *testing.T) {
	b := testbroker.New(t)
	w, _ := newDrainClient(t, b)

	got := make(chan Command, 1)
	w.dispatcher.RegisterHandler(TaskTypePing, func(ctx context.Context, ws *WebSocketClient, cmd Command) error {
		got <- cmd
		return nil
	})

	connectOnce(t, w)
	b.WaitForHeartbeats(1, 5*time.Second)

	exp := time.Now().Add(15 * time.Minute).Truncate(time.Second)
	if err := b.Dispatch(testbroker.Dispatch{
		DeviceUUID: w.cfg.DeviceUUID, TaskID: 77, Seq: 1, TaskType: TaskTypePing,
		Payload: map[string]interface{}{"host": "127.0.0.1"}, Exp: exp,
	}); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}

	select {
	case cmd := <-got:
		if cmd.TaskID != "77" || cmd.TaskType != TaskTypePing {
			t.Fatalf("command = %+v", cmd)
		}
		if cmd.ExpiresAt != exp.Unix() {
			t.Fatalf("ExpiresAt = %d, want the signed exp %d", cmd.ExpiresAt, exp.Unix())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the dispatched command never reached its handler")
	}
}

// The broker's pings are answered while the connect-time drain runs, before the
// command loop starts: replaying a large stored response can take minutes on a
// slow uplink, longer than the broker waits for a pong. A command the broker
// sends meanwhile is handled once the loop starts.
func TestConnect_PingsAreAnsweredDuringTheDrain(t *testing.T) {
	b := testbroker.New(t)
	w, _ := newDrainClient(t, b)
	handled := make(chan Command, 1)
	w.dispatcher.RegisterHandler(TaskTypePing, func(ctx context.Context, ws *WebSocketClient, cmd Command) error {
		handled <- cmd
		return nil
	})
	answered := make(chan bool, 1)
	w.SetPreDrainHook(func(ctx context.Context) {
		until := func(cond func() bool) bool {
			for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
				if cond() {
					return true
				}
			}
			return false
		}
		if !until(func() bool { return b.Connections() >= 1 }) {
			answered <- false
			return
		}
		if err := b.Ping(); err != nil {
			t.Errorf("ping: %v", err)
		}
		if err := b.Dispatch(testbroker.Dispatch{DeviceUUID: w.cfg.DeviceUUID, TaskID: 301, Seq: 1, TaskType: TaskTypePing,
			Payload: map[string]interface{}{}, Exp: time.Now().Add(15 * time.Minute)}); err != nil {
			t.Errorf("dispatch: %v", err)
		}
		answered <- until(func() bool { return b.Pongs() >= 1 })
	})
	connectOnce(t, w)
	if !<-answered {
		t.Fatal("the ping went unanswered during the drain")
	}
	select {
	case cmd := <-handled:
		if cmd.TaskID != "301" {
			t.Errorf("command = %+v", cmd)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the command sent during the drain never reached its handler")
	}
	// The first heartbeat's send must be over before the connection ends, or it
	// logs a failed send into the next test's capture.
	b.WaitForHeartbeats(1, 5*time.Second)
}

// A send holds the connection's lock for its whole write, which takes minutes
// for a large response on a slow uplink: the broker's pings are answered
// meanwhile, also after a command arrived during it.
func TestConnect_PingsAreAnsweredWhileASendHoldsTheConnection(t *testing.T) {
	b := testbroker.New(t)
	w, _ := newDrainClient(t, b)
	handled := make(chan struct{}, 1)
	w.dispatcher.RegisterHandler(TaskTypePing, func(ctx context.Context, ws *WebSocketClient, cmd Command) error {
		handled <- struct{}{}
		return nil
	})
	connectOnce(t, w)
	b.WaitForHeartbeats(1, 5*time.Second)

	w.mu.Lock() // what SendJSON holds while it writes
	err := b.Dispatch(testbroker.Dispatch{DeviceUUID: w.cfg.DeviceUUID, TaskID: 302, Seq: 1, TaskType: TaskTypePing,
		Payload: map[string]interface{}{}, Exp: time.Now().Add(15 * time.Minute)})
	if err == nil {
		select {
		case <-handled:
		case <-time.After(5 * time.Second):
			w.mu.Unlock()
			t.Fatal("the command sent while a send held the connection never reached its handler")
		}
		err = b.Ping()
	}
	answered := false
	for deadline := time.Now().Add(5 * time.Second); !answered && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		answered = b.Pongs() >= 1
	}
	w.mu.Unlock()
	if err != nil {
		t.Fatalf("ping: %v", err)
	}
	if !answered {
		t.Fatal("the ping went unanswered while a send held the connection")
	}
}

// A revocation the broker sends while commands wait in the reader's queue is
// what the connection's end reports, also when a send fails on the closed
// connection before the command loop reaches the close.
func TestConnect_ARevocationDuringTheDrainIsStillARefusal(t *testing.T) {
	b := testbroker.New(t)
	w, _ := newDrainClient(t, b)
	w.dispatcher.RegisterHandler(TaskTypePing, func(ctx context.Context, ws *WebSocketClient, cmd Command) error { return nil })
	// The command loop is not waited for when the connection ends: it stops at
	// its next read, after the command it is on, which records its sequence in
	// the state file of a temporary directory.
	t.Cleanup(func() { time.Sleep(200 * time.Millisecond) })
	w.SetPreDrainHook(func(ctx context.Context) {
		for deadline := time.Now().Add(5 * time.Second); b.Connections() < 1 && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		for i := int64(1); i <= 40; i++ {
			if err := b.Dispatch(testbroker.Dispatch{DeviceUUID: w.cfg.DeviceUUID, TaskID: 400 + i, Seq: uint64(i), TaskType: TaskTypePing,
				Payload: map[string]interface{}{}, Exp: time.Now().Add(15 * time.Minute)}); err != nil {
				t.Errorf("dispatch: %v", err)
			}
		}
		if err := b.Close(closeCodeDeviceRevoked, deviceRevokedReasonPrefix+" deleted"); err != nil {
			t.Errorf("close: %v", err)
		}
		time.Sleep(100 * time.Millisecond) // the close is read and echoed
	})

	errc := make(chan error, 1)
	go func() { errc <- w.connect(context.Background()) }()
	select {
	case err := <-errc:
		if _, permanent := classifyPermanentRefusal(err); !permanent {
			t.Fatalf("connect ended with %v, want the revocation", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("connect did not end")
	}
}

// A pong that waits longer than gorilla's own 1 s for the write lock, held by
// a fragment of a large message the broker is slow to take, is still sent.
func TestConnect_APongWaitsForAStalledFragment(t *testing.T) {
	b := testbroker.New(t)
	w, _ := newDrainClient(t, b)
	connectOnce(t, w)
	b.WaitForHeartbeats(1, 5*time.Second)

	b.PauseReading()
	if err := w.SendJSON(map[string]string{"type": "noop"}); err != nil {
		t.Fatal(err)
	}
	b.WaitFor("reading to pause", 5*time.Second, b.ReadingPaused)

	sent := make(chan error, 1)
	go func() { sent <- w.SendJSON(map[string]string{"type": "noop", "fill": strings.Repeat("A", 64<<20)}) }()
	time.Sleep(500 * time.Millisecond) // the socket buffers fill and a fragment's write blocks
	if err := b.Ping(); err != nil {
		t.Fatalf("ping: %v", err)
	}
	time.Sleep(2 * time.Second) // past gorilla's 1 s
	b.ResumeReading()

	if err := <-sent; err != nil {
		t.Fatalf("the large send: %v", err)
	}
	b.WaitFor("the pong", 10*time.Second, func() bool { return b.Pongs() >= 1 })
}

// The broker's connection has its send buffer capped, so a pong waits behind
// at most sendBufferCap. Linux reports twice the value set.
func TestConnect_TheSendBufferIsCapped(t *testing.T) {
	b := testbroker.New(t)
	w, _ := newDrainClient(t, b)
	connectOnce(t, w)
	b.WaitForHeartbeats(1, 5*time.Second)

	w.mu.Lock()
	tcp, ok := w.conn.NetConn().(*net.TCPConn)
	w.mu.Unlock()
	if !ok {
		t.Fatal("the connection is not TCP")
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var size int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		size, sockErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF)
	}); err != nil || sockErr != nil {
		t.Fatalf("read SO_SNDBUF: %v %v", err, sockErr)
	}
	if size < 256<<10 || size > 512<<10 {
		t.Errorf("SO_SNDBUF = %d, want 256 KiB (512 KiB as Linux reports it)", size)
	}
}
