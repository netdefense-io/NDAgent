// Package network provides networking functionality for NDAgent.
package network

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/gorilla/websocket"
	"go.uber.org/zap"

	"github.com/netdefense-io/ndagent/internal/config"
	"github.com/netdefense-io/ndagent/internal/directpeer"
	"github.com/netdefense-io/ndagent/internal/facts"
	"github.com/netdefense-io/ndagent/internal/firmware/track"
	"github.com/netdefense-io/ndagent/internal/logging"
	"github.com/netdefense-io/ndagent/internal/opnapi"
	"github.com/netdefense-io/ndagent/internal/pkgmgr"
	"github.com/netdefense-io/ndagent/internal/signing"
	"github.com/netdefense-io/ndagent/internal/state"
	"github.com/netdefense-io/ndagent/internal/status"
	"github.com/netdefense-io/ndagent/internal/taskstore"
	"github.com/netdefense-io/ndagent/internal/util"
	"github.com/netdefense-io/ndagent/pkg/version"
)

// WebSocket message types
const (
	MsgTypeAuthentication = "authentication"
	MsgTypeHeartbeat      = "heartbeat"
	MsgTypeTaskResponse   = "task_response"
)

// Authentication message sent on connection.
//
// Facts is the device-facts payload, sent on every connect so the broker
// has a current copy without waiting for a change to trigger a heartbeat
// carry. Omitted when collection failed; older brokers ignore it.
type AuthMessage struct {
	Type       string       `json:"type"`
	TokenUUID  string       `json:"token_uuid"`
	DeviceUUID string       `json:"device_uuid"`
	Version    string       `json:"version"`
	Facts      *facts.Facts `json:"facts,omitempty"`
	// DeviceKid is the hex kid of the on-disk key; the broker compares it
	// with the bound one. Omitted when the key cannot be loaded.
	DeviceKid string `json:"device_kid,omitempty"`
	// Proof asks the broker for the device-key challenge. Sent whenever the
	// key loads; an older broker ignores it and answers "authenticated".
	Proof string `json:"proof,omitempty"`
}

// hubProofVersion is the device-key proof this agent answers, and
// hubNonceSize the only nonce length it signs: a fixed length keeps the signed
// message's framing unambiguous.
const (
	hubProofVersion = "v1"
	hubNonceSize    = 32
)

// keyMismatchHint is shown when the broker reports a key mismatch without a
// message of its own.
const keyMismatchHint = "device key changed - rebind required"

// authProofMessage answers the broker's challenge.
type authProofMessage struct {
	Type string `json:"type"`
	Sig  string `json:"sig"`
}

// AuthResponse from server. KeyState and Message are absent from older
// brokers and from replies to an auth without a kid.
type AuthResponse struct {
	Status   string `json:"status"`
	Nonce    string `json:"nonce,omitempty"`
	Error    string `json:"error,omitempty"`
	KeyState any    `json:"key_state,omitempty"`
	Message  any    `json:"message,omitempty"`
}

// keyVerdict returns the reply's key_state and message, ignoring any value that
// is not a string so a malformed field can never fail auth.
func (r AuthResponse) keyVerdict() (state, message string) {
	state, _ = r.KeyState.(string)
	message, _ = r.Message.(string)
	return state, message
}

// KeyStateMismatch is the broker's verdict that the key this agent presented
// is not the one bound to the device.
const KeyStateMismatch = "mismatch"

// Command received from server, post-envelope-verification. Wire shape:
//
//	{
//	  "type": "task",
//	  "task_id": <int>,
//	  "task_code": "<8-char>",
//	  "task_type": "PING|SYNC|...",
//	  "envelope": "<base64 COSE_Sign1>",
//	  "pathfinder_session": "<uuid>"   // CONNECT only
//	}
//
// The agent's dispatch path verifies the envelope's signature, extracts
// the payload from its protected wrapping, and constructs the Command
// fields below from the verified bytes. Outer task_id is reconciled
// against the protected-header task_id for tamper-resistance.
type Command struct {
	TaskID   string // numeric, stringified for backwards compatibility
	TaskType string
	// ExpiresAt is the signed dispatch expiry in unix seconds, which NDManager
	// sets to the task's own expiry: the moment it stops waiting for an answer.
	// A task whose work can outlive the agent process bounds how long it keeps
	// trying to report an outcome by it.
	ExpiresAt         int64
	Payload           map[string]interface{} // verified payload bytes parsed as JSON object
	PathfinderSession string                 // CONNECT only; outer-frame routing token
}

// rawCommandFrame is what we read off the wire before envelope verification.
// Public-side downstream code never sees this — only the verified Command.
type rawCommandFrame struct {
	Type              string      `json:"type"`
	TaskID            interface{} `json:"task_id"`
	TaskCode          string      `json:"task_code,omitempty"`
	TaskType          string      `json:"task_type"`
	Envelope          string      `json:"envelope"`
	PathfinderSession string      `json:"pathfinder_session,omitempty"`
}

// taskIDToString normalizes the outer-frame task_id (which may arrive as
// a JSON number or a string) into the dispatcher's string form.
func taskIDToString(raw interface{}) string {
	switch v := raw.(type) {
	case string:
		return v
	case float64:
		return fmt.Sprintf("%.0f", v)
	case nil:
		return ""
	default:
		return fmt.Sprintf("%v", v)
	}
}

// TaskResponse sent back to server.
// Extra fields from Data map are flattened to top level (matching Python behavior).
type TaskResponse struct {
	Type             string                 `json:"type"`
	TaskID           string                 `json:"task_id"`
	Status           string                 `json:"status"`
	Message          string                 `json:"message,omitempty"`
	Content          string                 `json:"content,omitempty"`           // For PULL responses
	Results          interface{}            `json:"results,omitempty"`           // For SYNC responses
	ValidationErrors interface{}            `json:"validation_errors,omitempty"` // For SYNC errors
	Data             map[string]interface{} `json:"-"`                           // Internal use, not serialized
}

// Task status constants
const (
	TaskStatusCompleted  = "COMPLETED"
	TaskStatusFailed     = "FAILED"
	TaskStatusInProgress = "IN_PROGRESS"
)

// ShutdownRequestFunc is a callback to request agent shutdown (for RESTART task).
type ShutdownRequestFunc func()

// WebSocketClient manages the WebSocket connection to the server.
type WebSocketClient struct {
	cfg  *config.Config
	conn *websocket.Conn
	mu   sync.Mutex

	// Heartbeat manager
	heartbeat *HeartbeatManager

	// Device-facts collector. Read on every connect (auth message) and
	// on every heartbeat (attached only when changed).
	facts *facts.Collector

	// Command dispatcher
	dispatcher *CommandDispatcher

	// Shutdown callback for RESTART task
	shutdownCallback ShutdownRequestFunc

	// OPNsense API client for SYNC_API (nil if not configured)
	apiClient *opnapi.Client

	// State store — used by SendTaskResponse to acquire next_response_seq.
	state *state.Store

	// Task-state registry. SendTaskResponse marks the row terminal (for
	// COMPLETED/FAILED) before the wire send and marks delivered after
	// the wire send returns nil. nil-tolerant for tests and for any
	// caller path that doesn't pass a store.
	taskStore *taskstore.Store

	// Cached signing material for outbound responses.
	privMu     sync.Mutex
	privCached ed25519.PrivateKey
	kidCached  []byte

	// responseMu serializes the acquire-seq + COSE-sign + WriteJSON triple
	// so concurrent task goroutines can't interleave and put responses on
	// the wire out of seq order. Distinct from `mu` (which protects the
	// websocket connection itself) because heartbeats and other writes
	// shouldn't block behind a long sign.
	responseMu sync.Mutex

	// Status writer publishes connection lifecycle to the OPNsense
	// plugin GUI via /var/run/ndagent.status. Optional; nil-safe.
	statusWriter *status.Writer

	// preDrainHook runs on every connect, after auth succeeds and before the
	// drain. lifecycle.go uses it to let the FIRMWARE_UPGRADE reconciler decide
	// the rows the drain leaves to it. Optional; nil-safe.
	preDrainHook func(ctx context.Context)

	// authenticated is true from the moment the broker accepted this
	// connection's authentication message until the connection ends. Guarded by
	// mu.
	authenticated bool

	// inbound carries what the connection's reader read, from authentication
	// until the connection ends; nil while not connected. Not behind mu, which
	// a send holds for its whole write, so a read never waits for a write.
	inbound atomic.Pointer[inboundReader]

	// drainMu makes the drain's replay of undelivered rows and a task being
	// resolved and sent by CompleteInProgressTask mutually exclusive, so a row
	// that just turned terminal is sent by exactly one of them.
	drainMu sync.Mutex

	// observer is told when the broker accepts or ends this client's connection.
	// Guarded by mu.
	observer SessionObserver
}

// SessionObserver is told about the authenticated contact with the control
// plane: the broker accepted the agent's authentication, a heartbeat went out
// over that connection, the connection ended. The firmware dead-man measures its
// 30 days of silence from it.
type SessionObserver interface {
	SessionStarted(now time.Time)
	SessionAlive(now time.Time)
	SessionEnded(now time.Time)
}

// SetSessionObserver wires the observer. Optional; nil-safe.
func (w *WebSocketClient) SetSessionObserver(obs SessionObserver) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.observer = obs
}

func (w *WebSocketClient) sessionObserver() SessionObserver {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.observer
}

// NewWebSocketClient creates a new WebSocket client.
//
// `taskStore` and `lifecycleFor` are optional — pass nil to disable
// per-task persistence (tests). When set, they're plumbed both into
// the dispatcher (Begin at dispatch time) and into SendTaskResponse
// (Complete + MarkDelivered around the wire send).
func NewWebSocketClient(cfg *config.Config, stateStore *state.Store, taskStore *taskstore.Store, lifecycleFor LifecycleResolver, ndmKeys map[string]ed25519.PublicKey) *WebSocketClient {
	w := &WebSocketClient{
		cfg:        cfg,
		heartbeat:  NewHeartbeatManager(cfg.DeviceUUID, 60*time.Second),
		facts:      facts.New(cfg.ConfigXMLPath),
		dispatcher: NewCommandDispatcher(stateStore, taskStore, lifecycleFor, ndmKeys, cfg.DeviceUUID),
		state:      stateStore,
		taskStore:  taskStore,
	}
	w.heartbeat.SetFactsProvider(w.collectFacts)
	return w
}

// collectFacts builds the current facts payload. A collection failure is
// logged inside the collector and reported here as nil, which omits the
// field — it never fails the connect or the heartbeat.
func (w *WebSocketClient) collectFacts() *facts.Facts {
	f, err := w.facts.Collect()
	if err != nil {
		logging.Named("facts").Warnw("Device facts unavailable this cycle", "error", err)
		return nil
	}
	return f
}

// Run connects to the WebSocket server and maintains the connection.
// It handles authentication, heartbeats, and command processing.
// Returns when context is cancelled or an unrecoverable error occurs.
func (w *WebSocketClient) Run(ctx context.Context) error {
	log := logging.Named("websocket")

	// Initialize delay tracking for reconnection
	var totalDelay float64
	const maxTotalDelay = 60.0 // Cap at around 1 minute

	for {
		// Check for shutdown at start of each iteration
		select {
		case <-ctx.Done():
			log.Info("WebSocket client shutdown requested")
			return ctx.Err()
		default:
		}

		// Attempt connection
		err := w.connect(ctx)
		if err != nil {
			// Check if it's a shutdown
			if ctx.Err() != nil {
				log.Info("WebSocket connection cancelled during connect")
				return ctx.Err()
			}

			// A permanent refusal is not a connection problem, so
			// reconnecting cannot fix it. Return instead, which hands
			// control back to LifecycleManager and re-runs Phase 1 —
			// the only place that can find out whether this device is
			// pending, disabled or deleted. Retrying here is what made
			// a revoked device reconnect forever without ever asking.
			if refusal, permanent := classifyPermanentRefusal(err); permanent {
				log.Warnw("Broker refused the connection permanently; returning to the registration phase",
					"close_code", refusal.Code,
					"reason", refusal.Reason,
				)
				return refusal
			}

			log.Errorw("WebSocket connection failed",
				"error", err,
			)
		} else {
			// Connection was successful but ended
			// Reset delay on successful connection
			totalDelay = 0
		}

		// Calculate a random delay for reconnection (matching Python behavior)
		if totalDelay > maxTotalDelay {
			// If we're over the max, subtract a random amount
			subtractDelay := 10.0 + rand.Float64()*5.0 // 10-15 seconds
			totalDelay -= subtractDelay
		}

		// Add a new random delay
		newDelay := 5.0 + rand.Float64()*10.0 // 5-15 seconds
		totalDelay += newDelay

		actualDelay := time.Duration(totalDelay * float64(time.Second))
		log.Infow("WebSocket reconnecting",
			"delay_seconds", totalDelay,
		)

		if err := util.ShutdownAwareSleep(ctx, actualDelay); err != nil {
			log.Info("WebSocket reconnection cancelled during sleep")
			return err
		}
	}
}

// sendBufferCap caps the socket's send buffer, which a pong waits behind: at
// the broker's floor of 8 KiB/s (sendWriteMinRate) 256 KiB is 32 s, inside
// NDBroker's 120 s ping timeout (WS_PING_TIMEOUT_SECONDS). The kernel would
// otherwise grow the buffer (FreeBSD up to net.inet.tcp.sendbuf_max, 2 MiB by
// default: over 4 minutes at that rate). A change to it, to sendWriteMinRate or
// to the broker's ping timeout needs the others checked.
const sendBufferCap = 256 << 10

// dialCappedSendBuffer dials the broker's TCP connection with its send buffer
// capped at sendBufferCap. A cap the kernel refuses is logged and the
// connection kept.
func dialCappedSendBuffer(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		if err := tcp.SetWriteBuffer(sendBufferCap); err != nil {
			logging.Named("websocket").Warnw("Could not cap the socket's send buffer", "error", err)
		}
	}
	return conn, nil
}

// connect establishes a WebSocket connection and runs the communication loop.
func (w *WebSocketClient) connect(ctx context.Context) error {
	log := logging.Named("websocket")

	// Configure TLS
	tlsConfig := w.cfg.GetTLSConfig()
	dialer := websocket.Dialer{
		TLSClientConfig:  tlsConfig,
		HandshakeTimeout: 30 * time.Second,
		NetDialContext:   dialCappedSendBuffer,
	}

	log.Infow("Connecting to WebSocket server",
		"uri", w.cfg.ServerURIWS,
	)

	// Connect to WebSocket server
	conn, resp, err := dialer.DialContext(ctx, w.cfg.ServerURIWS, nil)
	if err != nil {
		w.cfg.ReportUntrustedCertificate(log, w.cfg.ServerURIWS, err)
		if resp != nil {
			log.Errorw("WebSocket dial failed",
				"status", resp.StatusCode,
				"error", err,
			)
		}
		return fmt.Errorf("websocket dial failed: %w", err)
	}
	defer func() {
		// Send clean close frame if context was cancelled (graceful shutdown)
		reason := ""
		if ctx.Err() != nil {
			closeClean(conn)
			reason = "shutdown"
		} else {
			conn.Close()
			reason = "connection ended"
		}
		w.mu.Lock()
		w.conn = nil
		w.inbound.Store(nil)
		wasAuthenticated := w.authenticated
		w.authenticated = false
		obs := w.observer
		w.mu.Unlock()
		if obs != nil && wasAuthenticated {
			obs.SessionEnded(time.Now())
		}
		w.markStatus(func(sw *status.Writer) error { return sw.MarkDisconnected(reason) })
	}()

	w.mu.Lock()
	w.conn = conn
	w.mu.Unlock()

	log.Infow("Connected to WebSocket server",
		"device_uuid", w.cfg.DeviceUUID,
	)

	// Authenticate
	if err := w.authenticate(ctx); err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}

	in := startInboundReader(conn)
	defer close(in.stop)
	w.inbound.Store(in)
	w.mu.Lock()
	w.authenticated = true
	obs := w.observer
	w.mu.Unlock()
	if obs != nil {
		obs.SessionStarted(time.Now())
	}

	log.Infow("Device authenticated successfully",
		"device_uuid", w.cfg.DeviceUUID,
	)
	w.markStatus(func(sw *status.Writer) error { return sw.MarkConnected(w.cfg.ServerURIWS) })

	w.reconcileAndDrain(ctx)

	// Run communication loop
	err = w.runCommunicationLoop(ctx)
	// The broker's close frame says why the connection ended (a refusal is
	// classified from it); a loop goroutine may fail first on the closed
	// connection while the command loop still works through queued commands.
	if peerClose := in.peerClose(); peerClose != nil && ctx.Err() == nil {
		return peerClose
	}
	return err
}

// preDrainHookTimeout and drainTimeout bound the two halves of the connect-time
// sequence. drainTimeout is checked between rows: one row's send is bounded by
// its own write deadline (sendWriteTimeout), up to about 17.5 minutes for a
// full frame.
const (
	preDrainHookTimeout = 15 * time.Second
	drainTimeout        = 30 * time.Second
)

// drainPendingResultsDir is where helpers leave their result files. A variable
// so tests can point it at a temp dir.
var drainPendingResultsDir = taskstore.DefaultPendingResultsDir

// reconcileAndDrain is what every connect does, right after auth and before the
// command loop starts pulling new commands: let the FIRMWARE_UPGRADE reconciler
// look at its rows, then replay what earlier handlers left behind.
//
// It runs on every reconnect, not once per agent start. A reconnect does not
// mean the agent restarted (the previous connection's handlers may still be
// winding down), and it does not mean the device rebooted (an update may still
// be running), so the drain leaves two kinds of row alone: a task whose handler
// is live in this process, and FIRMWARE_UPGRADE, whose outcome only the
// reconciler can read from the device. Both stay IN_PROGRESS and nothing is
// sent for them. What the reconciler resolves is already terminal by the time
// the drain replays it.
//
// Idempotent across reconnects: once the backlog is delivered there is nothing
// to send.
func (w *WebSocketClient) reconcileAndDrain(ctx context.Context) {
	if w.taskStore == nil {
		return
	}
	log := logging.Named("websocket")
	logf := func(format string, args ...interface{}) {
		log.Infow(fmt.Sprintf(format, args...))
	}

	// The hook may resolve rows through CompleteInProgressTask, which takes
	// drainMu itself, so it runs before the drain takes it.
	if w.preDrainHook != nil {
		hookCtx, cancel := context.WithTimeout(ctx, preDrainHookTimeout)
		w.preDrainHook(hookCtx)
		cancel()
	}

	w.drainMu.Lock()
	defer w.drainMu.Unlock()

	dctx, dcancel := context.WithTimeout(ctx, drainTimeout)
	defer dcancel()
	sent, derr := taskstore.DrainUndelivered(
		dctx,
		w.taskStore,
		drainPendingResultsDir,
		w,
		logf,
		pluginInstallPkgChecker,
		taskstore.WithDeferredTypes(TaskTypeFirmwareUpgrade, TaskTypeFirmwareTrack),
		taskstore.WithLiveness(w.dispatcher.IsTaskLive),
	)
	if derr != nil {
		log.Warnw("Task store drain returned error",
			"sent", sent, "error", derr,
		)
	} else if sent > 0 {
		log.Infow("Task store drain delivered responses",
			"count", sent,
		)
	}
}

// authenticate sends authentication message and waits for response.
func (w *WebSocketClient) authenticate(ctx context.Context) error {
	log := logging.Named("websocket")

	// Facts go out on every connect, so the broker's copy is current
	// even if nothing changed since the last session.
	deviceFacts := w.collectFacts()

	authMsg := AuthMessage{
		Type:       MsgTypeAuthentication,
		TokenUUID:  w.cfg.Token,
		DeviceUUID: w.cfg.DeviceUUID,
		Version:    version.Version,
		Facts:      deviceFacts,
	}
	priv, kid, keyErr := w.devicePrivkey()
	if keyErr == nil {
		authMsg.DeviceKid = hex.EncodeToString(kid)
		authMsg.Proof = hubProofVersion
	}

	log.Infow("Sending authentication message",
		"device_uuid", w.cfg.DeviceUUID,
		"version", version.Version,
		"facts_attached", deviceFacts != nil,
		"device_kid", authMsg.DeviceKid,
	)

	if err := w.SendJSON(authMsg); err != nil {
		return fmt.Errorf("failed to send auth message: %w", err)
	}

	// Wait for response with timeout
	w.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	defer w.conn.SetReadDeadline(time.Time{}) // Clear deadline

	_, message, err := w.conn.ReadMessage()
	if err != nil {
		return fmt.Errorf("failed to read auth response: %w", err)
	}

	var authResp AuthResponse
	if err := json.Unmarshal(message, &authResp); err != nil {
		return fmt.Errorf("failed to parse auth response: %w", err)
	}

	if authResp.Status == "challenge" && keyErr != nil {
		return fmt.Errorf("unexpected auth challenge: no device key to answer it")
	}
	if authResp.Status == "challenge" {
		nonce, err := base64.StdEncoding.DecodeString(authResp.Nonce)
		if err != nil || len(nonce) != hubNonceSize {
			return fmt.Errorf("malformed auth challenge")
		}
		signed := signing.HubAuthMessage(nonce, w.cfg.DeviceUUID, hubHost(w.cfg.ServerHost))
		if err := w.SendJSON(authProofMessage{
			Type: "auth_proof",
			Sig:  base64.StdEncoding.EncodeToString(ed25519.Sign(priv, signed)),
		}); err != nil {
			return fmt.Errorf("failed to send auth proof: %w", err)
		}
		if _, message, err = w.conn.ReadMessage(); err != nil {
			return fmt.Errorf("failed to read auth response: %w", err)
		}
		authResp = AuthResponse{}
		if err := json.Unmarshal(message, &authResp); err != nil {
			return fmt.Errorf("failed to parse auth response: %w", err)
		}
	}

	if authResp.Status != "authenticated" {
		state, msg := authResp.keyVerdict()
		if state == KeyStateMismatch {
			if msg == "" {
				msg = keyMismatchHint
			}
			log.Errorw("The broker refused this device: its key is not the one bound to the device",
				"device_uuid", w.cfg.DeviceUUID,
				"device_kid", authMsg.DeviceKid,
				"message", msg,
			)
			w.markStatus(func(sw *status.Writer) error { return sw.SetKeyState(KeyStateMismatch, msg) })
			return fmt.Errorf("authentication rejected: device key mismatch")
		}
		w.markStatus(func(sw *status.Writer) error { return sw.SetKeyState("", "") })
		return fmt.Errorf("authentication rejected: %s", authResp.Error)
	}

	keyState, msg := authResp.keyVerdict()
	if keyState == KeyStateMismatch {
		if msg == "" {
			msg = keyMismatchHint
		}
		log.Errorw("Device key does not match the one bound to this device; task responses will be rejected until it is rebound",
			"device_uuid", w.cfg.DeviceUUID,
			"device_kid", authMsg.DeviceKid,
			"message", msg,
		)
		w.markStatus(func(sw *status.Writer) error { return sw.SetKeyState(KeyStateMismatch, msg) })
	} else {
		w.markStatus(func(sw *status.Writer) error { return sw.SetKeyState("", "") })
	}

	// The broker now has this payload, so heartbeats stay quiet until it
	// changes or the resync window elapses.
	if deviceFacts != nil {
		w.heartbeat.NoteFactsSent(deviceFacts.Hash)
	}

	return nil
}

// runCommunicationLoop runs heartbeat and command processing concurrently.
func (w *WebSocketClient) runCommunicationLoop(ctx context.Context) error {
	log := logging.Named("websocket")

	// Create a context that we can cancel when any goroutine fails
	loopCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Channel to collect errors from goroutines
	errChan := make(chan error, 3)

	// Start heartbeat goroutine
	go func() {
		err := w.heartbeat.Run(loopCtx, w)
		if err != nil && loopCtx.Err() == nil {
			log.Errorw("Heartbeat ended",
				"error", err,
			)
		}
		errChan <- err
	}()

	// Start command receiver goroutine
	go func() {
		err := w.dispatcher.ReceiveCommands(loopCtx, w)
		if err != nil && loopCtx.Err() == nil {
			log.Errorw("Command receiver ended",
				"error", err,
			)
		}
		errChan <- err
	}()

	// Start task health monitor goroutine
	go func() {
		err := w.runHealthMonitor(loopCtx)
		errChan <- err
	}()

	// Wait for any goroutine to complete or context to be cancelled
	select {
	case <-loopCtx.Done():
		log.Info("Communication loop context cancelled")
		// Wait for goroutines to finish cleanup
		w.dispatcher.CleanupTasks()
		return loopCtx.Err()

	case err := <-errChan:
		// One of the goroutines ended
		log.Warnw("Communication loop ended",
			"error", err,
		)
		cancel() // Cancel other goroutines
		w.dispatcher.CleanupTasks()
		return err
	}
}

// runHealthMonitor logs task health status periodically.
func (w *WebSocketClient) runHealthMonitor(ctx context.Context) error {
	log := logging.Named("websocket")
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			log.Infow("Task health check",
				"heartbeats_sent", w.heartbeat.Count(),
				"active_tasks", w.dispatcher.ActiveTaskCount(),
			)
		}
	}
}

// A message's write, which holds the connection's lock, gets sendWriteFloor
// plus the time it takes at sendWriteMinRate: an 8 MiB frame (the broker's
// limit) gets about 17.5 minutes, enough for a 64 kbit/s link. NDBroker's
// device idle timeout is derived from the same limit and rate
// (DEVICE_MIN_UPLINK_BYTES_PER_SECOND; a test there keeps this deadline under
// it), so a change to sendWriteFloor, sendWriteMinRate or MaxTaskResponseFrame
// needs the matching broker change. The message goes out in fragments of the
// dialer's default 4 KiB write buffer, and the connection's reader
// (inboundReader) writes the pong to a broker ping between them; a larger
// buffer would hold the pong behind it. The pong still waits behind what the
// kernel's send buffer holds, which sendBufferCap bounds. A write that cannot finish in its time is on a dead
// connection: gorilla/websocket fails every later write on it, and the
// heartbeat's failure reconnects. A deadline a slow link could not meet would
// fail the same large response at every connect, since the drain sends it
// again first.
var (
	sendWriteFloor   = 30 * time.Second
	sendWriteMinRate = 8 << 10 // bytes per second
)

func sendWriteTimeout(size int) time.Duration {
	return sendWriteFloor + time.Duration(size)*time.Second/time.Duration(sendWriteMinRate)
}

// SendJSON sends a JSON message over the WebSocket connection.
func (w *WebSocketClient) SendJSON(v interface{}) error {
	// The bytes gorilla's WriteJSON sends: json.Encoder's output, with its
	// trailing newline.
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.conn == nil {
		return fmt.Errorf("websocket not connected")
	}

	if err := w.conn.SetWriteDeadline(time.Now().Add(sendWriteTimeout(len(data)))); err != nil {
		return err
	}
	return w.conn.WriteMessage(websocket.TextMessage, data)
}

// ReadMessage returns the next message the connection's reader read. After the
// read error that ends the connection it blocks until the connection is torn
// down, so a caller stops at the first error.
func (w *WebSocketClient) ReadMessage() (messageType int, p []byte, err error) {
	in := w.inbound.Load()
	if in == nil {
		return 0, nil, fmt.Errorf("websocket not connected")
	}
	select {
	case m := <-in.messages:
		// A command still queued when the connection ended is not handed out.
		select {
		case <-in.stop:
			return 0, nil, errConnectionEnded
		default:
		}
		return m.messageType, m.data, m.err
	case <-in.stop:
		return 0, nil, errConnectionEnded
	}
}

var errConnectionEnded = errors.New("websocket connection ended")

// inboundQueue is how many messages the reader holds for the command loop. A
// full queue stops the reading, and so the pongs, until the loop takes one.
const inboundQueue = 64

// inboundReader reads the connection from authentication on, so that the
// broker's pings are answered (gorilla answers a ping from inside a read) while
// the connect-time drain replays stored responses, which can take minutes on a
// slow uplink, before the command loop starts. Commands read meanwhile wait in
// messages for the loop.
type inboundReader struct {
	messages chan inboundMessage
	stop     chan struct{}

	mu    sync.Mutex
	close *websocket.CloseError // the broker's close frame, once it came
}

func (in *inboundReader) peerClose() error {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.close == nil {
		return nil
	}
	return in.close
}

type inboundMessage struct {
	messageType int
	data        []byte
	err         error
}

// startInboundReader starts the connection's only reader. It ends at the read
// error that follows the connection's close, or when stop is closed.
func startInboundReader(conn *websocket.Conn) *inboundReader {
	in := &inboundReader{messages: make(chan inboundMessage, inboundQueue), stop: make(chan struct{})}
	// gorilla's own ping handler gives the pong 1 s: on a slow uplink a pong
	// waiting for a fragment's write is dropped, and one whose write blocks
	// that long on a full send buffer fails every later write, the large one
	// under way included. The pong gets the floor of a message's write instead.
	conn.SetPingHandler(func(data string) error {
		err := conn.WriteControl(websocket.PongMessage, []byte(data), time.Now().Add(sendWriteFloor))
		var netErr net.Error
		if err == websocket.ErrCloseSent || (errors.As(err, &netErr) && netErr.Timeout()) {
			// The pong is dropped: it waited too long for the write lock, and the
			// connection stays usable, or its write timed out, and the next send
			// fails and reconnects.
			return nil
		}
		return err
	})
	// The broker's close frame is recorded before gorilla echoes it, so before
	// any write can fail on it.
	echo := conn.CloseHandler()
	conn.SetCloseHandler(func(code int, text string) error {
		in.mu.Lock()
		in.close = &websocket.CloseError{Code: code, Text: text}
		in.mu.Unlock()
		return echo(code, text)
	})
	go func() {
		for {
			mt, data, err := conn.ReadMessage()
			select {
			case in.messages <- inboundMessage{mt, data, err}:
			case <-in.stop:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	return in
}

// buildTaskResponseInner assembles the inner response object that becomes
// the signed envelope's payload. Pulled out of SendTaskResponse as its own
// pure function so it can be unit tested without a live device keypair,
// WebSocket connection or state store.
func buildTaskResponseInner(status, message string, data map[string]interface{}, log *zap.SugaredLogger) map[string]interface{} {
	inner := map[string]interface{}{
		"status":  status,
		"message": message,
	}
	if data == nil {
		return inner
	}

	if content, ok := data["content"].(string); ok {
		inner["content"] = content
	} else if contentMap, ok := data["content"].(map[string]interface{}); ok {
		contentBytes, err := json.Marshal(contentMap)
		if err != nil {
			log.Errorw("Failed to serialize content map", "error", err)
		} else {
			inner["content"] = string(contentBytes)
		}
	}
	if results, ok := data["results"]; ok {
		inner["results"] = results
	}
	if validationErrors, ok := data["validation_errors"]; ok {
		inner["validation_errors"] = validationErrors
	}
	// errors must reach the wire too — it's what the "(N errors)" count in
	// message refers to.
	if syncErrors, ok := data["errors"]; ok {
		inner["errors"] = syncErrors
	}
	// A PULL of a user or a group carries the device's verdict on whether the
	// account is administrator-equivalent. NDBroker reads it from this signed
	// response; a key added to data and not here never reaches it, and nothing
	// fails. Only a bool counts: anything else is no verdict.
	if adminEquivalent, ok := data["admin_equivalent"].(bool); ok {
		inner["admin_equivalent"] = adminEquivalent
	}
	// A FAILED FIRMWARE_TRACK task names the release it was moving to beside its
	// message. The control plane counts the failure against it, so only a detail
	// the contract accepts is sent; anything else is dropped and the failure
	// stays plain text.
	if detail, ok := data[track.FailureKey]; ok && status == TaskStatusFailed {
		if clean, valid := track.CleanFailureDetail(detail); valid {
			inner[track.FailureKey] = clean
		} else {
			log.Warnw("Dropping a firmware track failure detail the contract refuses", "detail", detail)
		}
	}
	// A direct-peer CONNECT says what happened to its session beside its
	// message. The control plane acts on it (a session reads as ready, or its
	// relay admission ends), so only an object the contract accepts for this
	// status is sent.
	if connect, ok := data[directpeer.ResultKey]; ok {
		if clean, valid := directpeer.CleanResult(status, connect); valid {
			inner[directpeer.ResultKey] = clean
		} else {
			log.Warnw("Dropping a remote session result the contract refuses", "status", status)
		}
	}

	return inner
}

func (w *WebSocketClient) verifyNotice() string {
	if w.cfg == nil {
		return ""
	}
	return w.cfg.IgnoredVerifyNotice()
}

// resultNotice is the notice a result's message gets: none for a result that
// carries content (a completed PULL or BACKUP), whose message NDBroker
// replaces with its own, so the notice would only make the frame larger and
// move the size BACKUP refuses up front.
func resultNotice(notice string, data map[string]interface{}) string {
	if _, ok := data["content"]; ok {
		return ""
	}
	return notice
}

// withVerifyNotice appends notice (config.IgnoredVerifyNotice: a setting that
// once turned verification off is off, and ignored) to the message of a
// terminal result, so whoever reads the result learns it. A message that is
// JSON is left as it is: NDCLI and NDManager parse those. A message that
// already carries a notice, as a replayed one does (written, perhaps, under
// other settings), keeps the one it has.
func withVerifyNotice(notice, status, message string) string {
	if notice == "" || (status != TaskStatusCompleted && status != TaskStatusFailed) {
		return message
	}
	trimmed := strings.TrimSpace(message)
	if config.CarriesIgnoredVerifyNotice(message) || (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
		return message
	}
	if trimmed == "" {
		return notice
	}
	text := strings.TrimRightFunc(message, unicode.IsSpace)
	if !strings.ContainsAny(text[len(text)-1:], ".!?") {
		text += "."
	}
	return text + " " + notice
}

// SendTaskResponse sends a task response to the server, wrapped in a
// COSE_Sign1 envelope signed by the device private key.
//
// Wire format:
//
//	{
//	  "type": "task_response",
//	  "task_id": <int>,
//	  "envelope": "<base64 COSE_Sign1>"
//	}
//
// The envelope's payload is the JSON-serialized response object
// ({status, message, content, results, validation_errors, errors,
// admin_equivalent, connect}).
//
// Concurrency: multiple task goroutines can call this simultaneously
// (e.g. an IN_PROGRESS heartbeat from one task racing with a final
// response from another). The triple
//
//	acquire seq → COSE sign → WS write
//
// runs under `responseMu` so seq order matches wire order; the broker's
// strict-> replay barrier on Device.last_response_seq depends on this.
// Distinct from the connection mutex so heartbeats stay live.
func (w *WebSocketClient) SendTaskResponse(taskID, status, message string, data map[string]interface{}) error {
	return w.sendTaskResponse(taskID, status, message, data, true)
}

// CompleteInProgressTask resolves a task this process has no handler for and
// delivers the outcome. It is for the party that decides after the handler is
// gone (the FIRMWARE_UPGRADE reconciler), as opposed to SendTaskResponse, which
// is the handler's own.
//
// The write is a compare-and-set on IN_PROGRESS, so at most one caller ever
// resolves a task, and the response is sent without rewriting the row, so a
// second writer cannot replace what the first recorded. The returned bool says
// whether this call resolved the task. When it did and the send failed the
// error is returned as well: the row is terminal and undelivered, and the next
// connect's drain replays it.
func (w *WebSocketClient) CompleteInProgressTask(taskID, status, message string) (bool, error) {
	return w.CompleteInProgressTaskWithData(taskID, status, message, nil)
}

// CompleteInProgressTaskWithData is CompleteInProgressTask for a task whose
// signed response carries more than a status and a message: the failure detail
// of a FIRMWARE_TRACK task. data is recorded with the outcome, so a replay of it
// carries the same keys.
func (w *WebSocketClient) CompleteInProgressTaskWithData(taskID, status, message string, data map[string]interface{}) (bool, error) {
	if w.taskStore == nil {
		return false, fmt.Errorf("no task store")
	}
	w.drainMu.Lock()
	defer w.drainMu.Unlock()

	log := logging.Named("websocket")
	notice := w.verifyNotice()
	message = withVerifyNotice(resultNotice(notice, data), status, message)
	resultBytes, err := json.Marshal(buildTaskResponseInner(status, message, data, log))
	if err != nil {
		return false, fmt.Errorf("marshal inner response: %w", err)
	}
	status, message, data, resultBytes, err = fitTaskResponse(taskID, status, message, notice, data, resultBytes, log)
	if err != nil {
		return false, err
	}
	won, err := w.taskStore.CompleteIfInProgress(taskID, status, message, resultBytes)
	if err != nil || !won {
		return false, err
	}
	return true, w.sendTaskResponse(taskID, status, message, data, false)
}

// sendTaskResponse is SendTaskResponse with the choice of whether a terminal
// status is first written to the task store. record=false is for a caller that
// has already written the row (CompleteInProgressTask).
func (w *WebSocketClient) sendTaskResponse(taskID, status, message string, data map[string]interface{}, record bool) error {
	log := logging.Named("websocket")
	notice := w.verifyNotice()
	message = withVerifyNotice(resultNotice(notice, data), status, message)

	innerBytes, err := json.Marshal(buildTaskResponseInner(status, message, data, log))
	if err != nil {
		return fmt.Errorf("marshal inner response: %w", err)
	}
	status, message, _, innerBytes, err = fitTaskResponse(taskID, status, message, notice, data, innerBytes, log)
	if err != nil {
		return err
	}

	priv, kid, err := w.devicePrivkey()
	if err != nil {
		return fmt.Errorf("load device private key: %w", err)
	}

	taskIDInt, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return fmt.Errorf("task_id %q is not an integer: %w", taskID, err)
	}

	w.responseMu.Lock()
	defer w.responseMu.Unlock()

	if w.state == nil {
		// Should never happen — NewWebSocketClient sets it.
		return fmt.Errorf("internal: state store not wired into WebSocketClient")
	}

	// Record the terminal status to the task registry BEFORE the wire
	// send. If the wire send fails we still have the result on disk; the
	// next connect's drain will replay it. IN_PROGRESS frames don't touch
	// the store — only terminal rows are interesting for replay.
	isTerminal := status == TaskStatusCompleted || status == TaskStatusFailed
	if isTerminal && record && w.taskStore != nil {
		if cErr := w.taskStore.Complete(taskID, status, message, innerBytes); cErr != nil {
			log.Warnw("taskstore.Complete failed; response will go out unrecorded",
				"task_id", taskID, "error", cErr,
			)
		}
	}

	// A frame written before the broker accepted the authentication message
	// would be read as that message. A handler left over from the previous
	// connection, or the reconciler, can call in that window. The outcome is
	// recorded above, so the drain that follows authentication delivers it.
	if !w.isAuthenticated() {
		return errNotAuthenticated
	}

	seq, err := w.state.AcquireNextResponseSeq()
	if err != nil {
		return fmt.Errorf("acquire response seq: %w", err)
	}

	envelope, err := signing.BuildResponseEnvelope(priv, kid, taskIDInt, w.cfg.DeviceUUID, innerBytes, seq, 0)
	if err != nil {
		return fmt.Errorf("build response envelope: %w", err)
	}

	frame := map[string]interface{}{
		"type":     MsgTypeTaskResponse,
		"task_id":  taskIDInt,
		"envelope": base64.StdEncoding.EncodeToString(envelope),
	}

	log.Debugw("Sending signed task response",
		"task_id", taskID,
		"status", status,
		"message", message,
		"seq", seq,
		"envelope_size", len(envelope),
	)

	if err := w.SendJSON(frame); err != nil {
		return err
	}

	// Wire send succeeded — mark delivered so the connect-time drain
	// doesn't replay this response on the next reauth.
	if isTerminal && w.taskStore != nil {
		if dErr := w.taskStore.MarkDelivered(taskID); dErr != nil {
			log.Warnw("taskstore.MarkDelivered failed; response may be re-sent on the next connect",
				"task_id", taskID, "error", dErr,
			)
		}
	}
	return nil
}

// devicePrivkey lazily loads the agent's Ed25519 private key from
// cfg.DevicePrivKey, caching it on the client. The kid is derived
// once from the public component.
func (w *WebSocketClient) devicePrivkey() (ed25519.PrivateKey, []byte, error) {
	w.privMu.Lock()
	defer w.privMu.Unlock()
	if w.privCached != nil {
		return w.privCached, w.kidCached, nil
	}
	priv, err := signing.PrivateKeyFromBase64(w.cfg.DevicePrivKey)
	if err != nil {
		return nil, nil, err
	}
	pub := signing.PublicKeyFromPrivate(priv)
	kid := signing.KidFromPubkey(pub)
	w.privCached = priv
	w.kidCached = kid
	return priv, kid, nil
}

// GetTLSConfig returns the TLS configuration for the WebSocket connection.
func (w *WebSocketClient) GetTLSConfig() *tls.Config {
	return w.cfg.GetTLSConfig()
}

// errNotAuthenticated is what a task response gets when the connection has not
// been authenticated (or has ended): the response is recorded, not sent.
var errNotAuthenticated = errors.New("websocket not authenticated")

func (w *WebSocketClient) isAuthenticated() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.authenticated && w.conn != nil
}

// IsConnected returns true if the WebSocket is connected.
func (w *WebSocketClient) IsConnected() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.conn != nil
}

// IsTestMode returns true if the agent is running in test mode.
func (w *WebSocketClient) IsTestMode() bool {
	return w.cfg.IsTestMode()
}

// RejectDangerousSnippets returns whether the device-local dangerous-
// snippet-field gate is enabled (default true/secure — grandfathered
// fleets carry an explicit false in ndagent.conf, see config.Config's
// RejectDangerousSnippets doc comment). When true, SYNC_API rejects
// individual USER/GROUP/ZABBIX_* snippet elements that carry a dangerous
// field instead of applying them — see internal/opnapi.DangerousUserFields
// and friends for the field set.
func (w *WebSocketClient) RejectDangerousSnippets() bool {
	return w.cfg.RejectDangerousSnippets
}

// RejectCustomSoftwareSources returns whether this device refuses every
// custom package repository and external package (default false).
func (w *WebSocketClient) RejectCustomSoftwareSources() bool {
	return w.cfg.RejectCustomSoftwareSources
}

// GetRemoteAccessPolicy returns the device-local ceiling on CONNECT
// sessions ("full", "readonly", or "disabled"; default "full"). The
// control plane may request a session at or below this ceiling and never
// above it — see config.RemoteAccessPolicy for why this value is not
// reachable from the control plane. Falls back to the most restrictive
// policy if the value is somehow empty at this point, so a missing value
// can never silently permit more than the operator asked for (validate()
// already normalizes, this is the same belt-and-suspenders shape as
// GetWebadminReadOnlyUser).
func (w *WebSocketClient) GetRemoteAccessPolicy() config.RemoteAccessPolicy {
	if !w.cfg.RemoteAccessPolicy.Valid() {
		return config.RemoteAccessDisabled
	}
	return w.cfg.RemoteAccessPolicy
}

// GetConfigXMLPath returns the path to the OPNsense config.xml file.
func (w *WebSocketClient) GetConfigXMLPath() string {
	return w.cfg.ConfigXMLPath
}

// SetStatusWriter wires the runtime status publisher used by the
// OPNsense plugin GUI. Safe to call before Run; nil-safe inside the
// hot path.
func (w *WebSocketClient) SetStatusWriter(sw *status.Writer) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.statusWriter = sw
}

// TouchStatus refreshes the status file's UpdatedAt timestamp without
// changing state. Called from the heartbeat loop so a stalled agent
// shows up as stale to the GUI even if it never crashed cleanly.
func (w *WebSocketClient) TouchStatus() {
	w.markStatus(func(sw *status.Writer) error { return sw.Touch() })
}

// markStatus reports a connection-state transition. Best-effort; status
// file errors must not affect connectivity.
func (w *WebSocketClient) markStatus(fn func(*status.Writer) error) {
	w.mu.Lock()
	sw := w.statusWriter
	w.mu.Unlock()
	if sw == nil {
		return
	}
	_ = fn(sw)
}

// SetShutdownCallback sets the callback for requesting agent shutdown (used by RESTART task).
func (w *WebSocketClient) SetShutdownCallback(fn ShutdownRequestFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.shutdownCallback = fn
}

// RequestShutdown triggers the shutdown callback if set.
func (w *WebSocketClient) RequestShutdown() {
	w.mu.Lock()
	callback := w.shutdownCallback
	w.mu.Unlock()

	if callback != nil {
		callback()
	}
}

// SetAPIClient sets the OPNsense API client for SYNC_API operations.
func (w *WebSocketClient) SetAPIClient(client *opnapi.Client) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.apiClient = client
}

// GetAPIClient returns the OPNsense API client (may be nil if not configured).
func (w *WebSocketClient) GetAPIClient() *opnapi.Client {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.apiClient
}

// GetTaskStore returns the per-task persistence registry. Task handlers may
// call this to persist extra metadata (e.g. PLUGIN_INSTALL stores package name
// and target version via store.SetTaskMeta so the connect-time drain can perform
// a version-aware resolution). Returns nil when the store was not opened (tests
// or environments without /var/db/ndagent write access).
func (w *WebSocketClient) GetTaskStore() *taskstore.Store {
	return w.taskStore
}

// SetPreDrainHook registers a callback that runs on every connect, after WS
// auth and before the drain. lifecycle.go uses it to let the FIRMWARE_UPGRADE
// reconciler resolve the rows the drain leaves to it. Set it before Run.
func (w *WebSocketClient) SetPreDrainHook(fn func(ctx context.Context)) {
	w.preDrainHook = fn
}

// AddPreDrainHook runs fn after the hook already set, if any, in the same
// connect-time slot and under the same bound. Two reconcilers share it: the one
// for FIRMWARE_UPGRADE rows and the one for FIRMWARE_TRACK rows.
func (w *WebSocketClient) AddPreDrainHook(fn func(ctx context.Context)) {
	prev := w.preDrainHook
	w.preDrainHook = func(ctx context.Context) {
		if prev != nil {
			prev(ctx)
		}
		fn(ctx)
	}
}

// pluginInstallPkgChecker is the PluginInstallChecker wired into the
// connect-time drain. It queries pkg(8) for the installed version of
// packageName and returns it so the drain can determine whether a
// PLUGIN_INSTALL task that lacks a drop file actually succeeded.
//
// When target is "" (latest), any installed version is accepted by the
// drain logic. When target is a specific semver, the drain compares
// installed == target. This function only reports the installed version;
// the comparison is the drain's responsibility.
//
// pkg(8) lives in /usr/sbin, which is in the default rc.d PATH, so
// DeviceExecEnv() is not strictly required here — but pkgmgr.Query uses
// it internally for consistency with other on-device execs.
func pluginInstallPkgChecker(ctx context.Context, packageName, _ string) (string, error) {
	statuses, err := pkgmgr.Query(ctx, []string{packageName})
	if err != nil {
		return "", err
	}
	if len(statuses) == 0 {
		return "", nil
	}
	return statuses[0].InstalledVersion, nil
}

// SetHeavyProvider wires the heavy-telemetry cache reader into the
// heartbeat path. lifecycle.go calls this for every phase, before Run, with
// the process's one HeavyCollector; the provider is just a thin getter on
// the collector and is safe to call concurrently with heartbeats.
// The cache's OPNsense version is also the facts collector's fallback for
// when the local version file, its source, cannot be read.
func (w *WebSocketClient) SetHeavyProvider(fn HeavyProvider) {
	w.heartbeat.SetHeavyProvider(fn)
	if fn == nil {
		w.facts.SetOPNsenseVersionProvider(nil)
		return
	}
	w.facts.SetOPNsenseVersionProvider(func() string {
		snap := fn()
		if snap == nil || snap.Updates == nil || snap.Updates.FirmwareStatus == nil {
			return ""
		}
		return snap.Updates.OPNsenseVersion
	})
}

// GetPathfinderHost returns the Pathfinder server URL.
func (w *WebSocketClient) GetPathfinderHost() string {
	return w.cfg.PathfinderHost
}

// GetPathfinderTLSConfig returns the TLS configuration for Pathfinder connections.
func (w *WebSocketClient) GetPathfinderTLSConfig() *tls.Config {
	return w.cfg.GetPathfinderTLSConfig()
}

// ReportUntrustedCertificate logs the TLS Mode hint when err is a
// control-plane handshake that failed on an untrusted certificate; see
// config.Config.ReportUntrustedCertificate.
func (w *WebSocketClient) ReportUntrustedCertificate(log *zap.SugaredLogger, endpoint string, err error) bool {
	return w.cfg.ReportUntrustedCertificate(log, endpoint, err)
}

// GetPathfinderShell returns the shell to use for Pathfinder sessions.
func (w *WebSocketClient) GetPathfinderShell() string {
	return w.cfg.PathfinderShell
}

// GetDeviceUUID returns the device UUID for Pathfinder registration.
func (w *WebSocketClient) GetDeviceUUID() string {
	return w.cfg.DeviceUUID
}

// GetWebadminUser returns the username for webadmin sessions.
func (w *WebSocketClient) GetWebadminUser() string {
	return w.cfg.WebadminUser
}

// GetWebadminReadOnlyUser returns the locally configured OPNsense username
// used for read-only webadmin sessions (CONNECT read_only=true). Falls back
// to "netdefense-readonly" if the config value is empty so a missing conf
// line never silently elevates to the admin user.
func (w *WebSocketClient) GetWebadminReadOnlyUser() string {
	if w.cfg.WebadminReadOnlyUser == "" {
		return "netdefense-readonly"
	}
	return w.cfg.WebadminReadOnlyUser
}

// GetWebadminSessionDir returns the PHP session directory for webadmin.
func (w *WebSocketClient) GetWebadminSessionDir() string {
	return w.cfg.WebadminSessionDir
}

// GetWebadminPort returns the detected webadmin port.
func (w *WebSocketClient) GetWebadminPort() int {
	return w.cfg.WebadminPort
}

// closeFrameWait bounds how long the close frame of a graceful shutdown waits
// to go out; a variable so tests can shorten it.
var closeFrameWait = 5 * time.Second

// closeClean sends a WebSocket close frame, which tells the server the
// disconnect was intentional, then closes the connection.
//
// It takes the connection from its caller and never waits for w.mu: SendJSON
// holds w.mu for the whole write, up to its deadline (minutes for a large
// frame), so a write stuck on a peer that stopped reading would hold the
// shutdown that long. gorilla allows WriteControl and Close beside another
// writer: the frame waits at most closeFrameWait for that write to give way,
// and Close then fails the stuck write, which releases w.mu.
func closeClean(conn *websocket.Conn) {
	logging.Named("websocket").Debug("Sending WebSocket close frame")
	_ = conn.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
		time.Now().Add(closeFrameWait))
	conn.Close()
}

// hubHost is the host the device-key proof binds: the configured server host,
// lower case, without brackets or a trailing dot, the way the broker reads its
// Host header.
func hubHost(serverHost string) string {
	return strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(serverHost), "[]")), ".")
}
