package signing

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

// The same vector is in NDBroker tests/test_device_proof.py: both sides must
// sign and verify these exact bytes.
const (
	hubVectorPub = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
	hubVectorSig = "c6c9d80c306450d57f65577a278d7650cef0c62807976635f3d91ecf1d382ccf" +
		"568dfa93ec8baeb69f87496eb7b2619fefd161e02c8138d727b7d2d5c5967a0f"
	hubVectorUUID = "44444444-4444-4444-4444-444444444444"
	hubVectorHost = "dev-hub.netdefense.io"
)

func TestHubAuthMessageMatchesTheSharedVector(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	nonce := bytes.Repeat([]byte{0xaa}, 32)

	msg := HubAuthMessage(nonce, hubVectorUUID, hubVectorHost)

	want := append(append(append(append([]byte("NetDefense hub-auth v1\x00"), nonce...), hubVectorUUID...), 0), hubVectorHost...)
	if !bytes.Equal(msg, want) {
		t.Fatalf("HubAuthMessage = %x, want %x", msg, want)
	}
	if got := hex.EncodeToString(PublicKeyFromPrivate(priv)); got != hubVectorPub {
		t.Fatalf("public key = %s, want %s", got, hubVectorPub)
	}
	if got := hex.EncodeToString(ed25519.Sign(priv, msg)); got != hubVectorSig {
		t.Fatalf("signature = %s, want %s", got, hubVectorSig)
	}
}
