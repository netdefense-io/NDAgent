package network

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gorilla/websocket"

	"github.com/netdefense-io/ndagent/internal/config"
	"github.com/netdefense-io/ndagent/internal/signing"
	"github.com/netdefense-io/ndagent/internal/status"
)

// challengeRoundTrip runs authenticate against a broker that challenges the
// agent, checks the signed answer against pub when it is set, and replies with
// `final(signatureOK)`. It returns the auth frame, the answer frame, the status
// file and the authenticate error.
func challengeRoundTrip(t *testing.T, privB64 string, pub ed25519.PublicKey, final func(bool) string) (map[string]any, map[string]any, map[string]any, error) {
	t.Helper()
	nonce := []byte(strings.Repeat("n", 32))
	type frames struct{ auth, proof map[string]any }
	got := make(chan frames, 1)
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(rw, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		var f frames
		if c.ReadJSON(&f.auth) != nil {
			return
		}
		_ = c.WriteJSON(map[string]string{"status": "challenge", "nonce": base64.StdEncoding.EncodeToString(nonce)})
		if c.ReadJSON(&f.proof) != nil {
			return
		}
		sig, _ := base64.StdEncoding.DecodeString(f.proof["sig"].(string))
		ok := pub != nil && ed25519.Verify(pub, signing.HubAuthMessage(nonce, "device-uuid", "dev-hub.netdefense.io"), sig)
		got <- f
		_ = c.WriteMessage(websocket.TextMessage, []byte(final(ok)))
	}))
	defer srv.Close()

	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	statusPath := filepath.Join(t.TempDir(), "ndagent.status")
	cfg := &config.Config{
		Token:         "token-uuid",
		DeviceUUID:    "device-uuid",
		DevicePrivKey: privB64,
		ServerHost:    "Dev-Hub.NetDefense.io",
		ConfigXMLPath: filepath.Join(t.TempDir(), "absent.xml"),
	}
	w := NewWebSocketClient(cfg, nil, nil, nil, map[string]ed25519.PublicKey{})
	w.conn = conn
	w.statusWriter = status.NewWriter(statusPath, "1.0.0", "abc", "device-uuid")

	authErr := w.authenticate(context.Background())

	var f frames
	select {
	case f = <-got:
	default:
	}
	var snap map[string]any
	if raw, err := os.ReadFile(statusPath); err == nil {
		_ = json.Unmarshal(raw, &snap)
	}
	return f.auth, f.proof, snap, authErr
}

func keyPair(t *testing.T) (string, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := signing.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(priv.Seed()), pub
}

func TestAuthAnswersTheChallengeWithTheDeviceKey(t *testing.T) {
	priv, pub := keyPair(t)
	auth, proof, _, err := challengeRoundTrip(t, priv, pub, func(ok bool) string {
		if ok {
			return `{"status":"authenticated"}`
		}
		return `{"status":"bad proof"}`
	})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if auth["proof"] != "v1" {
		t.Fatalf("auth frame asks for no proof: %v", auth)
	}
	if proof["type"] != "auth_proof" {
		t.Fatalf("proof frame = %v", proof)
	}
}

func TestAuthProofSignedByAnotherKeyIsRefused(t *testing.T) {
	priv, _ := keyPair(t)
	_, other := keyPair(t)
	_, _, _, err := challengeRoundTrip(t, priv, other, func(ok bool) string {
		if ok {
			return `{"status":"authenticated"}`
		}
		return `{"status":"rejected"}`
	})
	if err == nil || !strings.Contains(err.Error(), "authentication rejected") {
		t.Fatalf("authenticate = %v, want the broker's refusal", err)
	}
}

func TestAuthRejectedForAKeyMismatchShowsTheRebindHint(t *testing.T) {
	priv, _ := keyPair(t)
	const msg = "device key changed - rebind required: ndcli device rebind-token bt007"
	reply, _ := json.Marshal(map[string]string{"status": "rejected", "key_state": "mismatch", "message": msg})
	_, _, snap, err := challengeRoundTrip(t, priv, nil, func(bool) string { return string(reply) })
	if err == nil || !strings.Contains(err.Error(), "device key mismatch") {
		t.Fatalf("authenticate = %v, want a key mismatch refusal", err)
	}
	if _, permanent := classifyPermanentRefusal(err); permanent {
		t.Fatalf("a key mismatch must reconnect with backoff, not return to registration: %v", err)
	}
	if snap["key_state"] != "mismatch" || snap["key_message"] != msg {
		t.Fatalf("status file = %v", snap)
	}
}

func TestAuthAsksNoProofWithoutAKey(t *testing.T) {
	sent, _, err := authRoundTrip(t, "", `{"status":"authenticated"}`)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if _, ok := sent["proof"]; ok {
		t.Fatalf("proof asked for without a key: %v", sent)
	}
}

func TestAuthAcceptsABrokerThatSendsNoChallenge(t *testing.T) {
	priv, _ := newKey(t)
	sent, _, err := authRoundTrip(t, priv, `{"status":"authenticated"}`)
	if err != nil {
		t.Fatalf("an older broker's plain reply must authenticate: %v", err)
	}
	if sent["proof"] != "v1" {
		t.Fatalf("auth frame = %v", sent)
	}
}

func TestHubHostIsLowerCaseWithoutBrackets(t *testing.T) {
	for in, want := range map[string]string{
		"Dev-Hub.NetDefense.io": "dev-hub.netdefense.io",
		" hub.netdefense.io ":   "hub.netdefense.io",
		"hub.netdefense.io.":    "hub.netdefense.io",
		"[2001:DB8::1]":         "2001:db8::1",
	} {
		if got := hubHost(in); got != want {
			t.Errorf("hubHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAuthRefusesAMalformedChallenge(t *testing.T) {
	priv, _ := keyPair(t)
	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	for _, reply := range []string{`{"status":"challenge"}`, `{"status":"challenge","nonce":"%%%"}`,
		`{"status":"challenge","nonce":"` + short + `"}`} {
		_, _, err := authRoundTrip(t, priv, reply)
		if err == nil || !strings.Contains(err.Error(), "malformed auth challenge") {
			t.Fatalf("reply %s: authenticate = %v", reply, err)
		}
	}
}

func TestAuthAChallengeWithoutAKeyFails(t *testing.T) {
	nonce := base64.StdEncoding.EncodeToString(make([]byte, 32))
	_, _, err := authRoundTrip(t, "", `{"status":"challenge","nonce":"`+nonce+`"}`)
	if err == nil || !strings.Contains(err.Error(), "unexpected auth challenge") {
		t.Fatalf("authenticate = %v", err)
	}
}

func TestAuthAProofTheBrokerClosesWith1008IsAPermanentRefusal(t *testing.T) {
	priv, _ := keyPair(t)
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(rw, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		var m map[string]any
		_ = c.ReadJSON(&m)
		_ = c.WriteJSON(map[string]string{"status": "challenge", "nonce": base64.StdEncoding.EncodeToString(make([]byte, 32))})
		_ = c.ReadJSON(&m)
		_ = c.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(1008, "authentication failed"))
	}))
	defer srv.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	w := NewWebSocketClient(&config.Config{Token: "t", DeviceUUID: "device-uuid", DevicePrivKey: priv,
		ServerHost: "dev-hub.netdefense.io", ConfigXMLPath: filepath.Join(t.TempDir(), "absent.xml")},
		nil, nil, nil, map[string]ed25519.PublicKey{})
	w.conn = conn

	authErr := w.authenticate(context.Background())

	if refusal, permanent := classifyPermanentRefusal(authErr); !permanent || refusal.Code != 1008 {
		t.Fatalf("authenticate = %v, want a permanent 1008 refusal", authErr)
	}
}

func TestAuthALegacyBrokerReportsAMismatchAfterTheChallenge(t *testing.T) {
	priv, _ := keyPair(t)
	reply := `{"status":"authenticated","key_state":"mismatch"}`
	_, _, snap, err := challengeRoundTrip(t, priv, nil, func(bool) string { return reply })
	if err != nil {
		t.Fatalf("a legacy broker admits the session: %v", err)
	}
	if snap["key_state"] != "mismatch" || snap["key_message"] != keyMismatchHint {
		t.Fatalf("status file = %v", snap)
	}
}

func TestAuthARejectedMismatchWithoutAMessageShowsTheDefaultHint(t *testing.T) {
	priv, _ := keyPair(t)
	_, _, snap, err := challengeRoundTrip(t, priv, nil, func(bool) string {
		return `{"status":"rejected","key_state":"mismatch"}`
	})
	if err == nil {
		t.Fatal("a rejected reply must fail authentication")
	}
	if snap["key_message"] != keyMismatchHint {
		t.Fatalf("status file = %v", snap)
	}
}
