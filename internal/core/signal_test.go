//go:build unix

package core

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The signal checks run in a child process: signal.Notify is process-wide, and
// a SIGHUP nothing catches ends the process that receives it.
const signalChildEnv = "NDAGENT_SIGNAL_TEST_CHILD"

func TestSignalChild(t *testing.T) {
	mode := os.Getenv(signalChildEnv)
	if mode == "" {
		t.Skip("run by the SIGHUP tests in a child process")
	}
	if mode == "nohup" {
		signal.Ignore(syscall.SIGHUP)
	}
	s := NewShutdownCoordinator()
	s.SetupSignalHandlers()
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("kill: %v", err)
	}
	select {
	case <-s.Context().Done():
		os.Stdout.WriteString("RESULT=shutdown\n")
	case <-time.After(500 * time.Millisecond):
		os.Stdout.WriteString("RESULT=running\n")
	}
}

// runSignalChild runs the child, which this process supervises as daemon(8)
// would when supervised is set: the supervisor pidfile names its parent.
func runSignalChild(t *testing.T, mode string, supervised bool) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestSignalChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), signalChildEnv+"="+mode, SupervisorPidfileEnv+"=")
	if supervised {
		pidfile := filepath.Join(t.TempDir(), "ndagent.daemon.pid")
		if err := os.WriteFile(pidfile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd.Env = append(cmd.Env, SupervisorPidfileEnv+"="+pidfile)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child (%s) failed: %v\n%s", mode, err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "RESULT=") {
			return strings.TrimPrefix(line, "RESULT=")
		}
	}
	t.Fatalf("child (%s) reported nothing:\n%s", mode, out)
	return ""
}

func TestASupervisedAgentIgnoresSIGHUP(t *testing.T) {
	if got := runSignalChild(t, "run", true); got != "running" {
		t.Fatalf("a supervised agent given SIGHUP: got %q, want it still running", got)
	}
}

func TestAnAgentStartedByHandShutsDownOnSIGHUP(t *testing.T) {
	if got := runSignalChild(t, "run", false); got != "shutdown" {
		t.Fatalf("an agent started by hand given SIGHUP: got %q, want a graceful shutdown", got)
	}
}

func TestAnAgentStartedUnderNohupKeepsRunningOnSIGHUP(t *testing.T) {
	if got := runSignalChild(t, "nohup", false); got != "running" {
		t.Fatalf("an agent started with SIGHUP ignored, given SIGHUP: got %q, want it still running", got)
	}
}
