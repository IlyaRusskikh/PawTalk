package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRelaySignalPreKeyGoNodeProof(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is not installed; run prekey signature interop on the Client verification host")
	}
	now := time.Now().Truncate(time.Millisecond)
	signer := newTestMemberSigner(81)
	roster := verifiedTestRelayRoster(t, signTestRelayRoster(t, signer.root, signer.device, verifiedRelayRoster{}, now))
	stored := storedRelayRoster{verifiedRelayRoster: roster}
	public := signer.device.Public().(ed25519.PublicKey)
	encode := base64.RawURLEncoding.EncodeToString
	ecPublic := encode(append([]byte{0x05}, bytes.Repeat([]byte{0x3b}, 32)...))
	pqPublic := encode(append([]byte{0x08}, bytes.Repeat([]byte{0x5c}, 1568)...))
	signature := encode(bytes.Repeat([]byte{0x33}, 64))
	expected := relaySignalPreKeyProof{
		Version: 1, RelayID: strings.Repeat("b", 64), GenerationID: strings.Repeat("c", 64),
		ProfileID: roster.profileID, DeviceID: publicKeyID(public), RosterHead: roster.head,
		ExpiresAtMS: now.Add(time.Minute).UnixMilli(), RegistrationID: 0x3fff,
		SignalPublicKey: ecPublic, SignedPreKeyID: 1, SignedPreKeyPublic: ecPublic,
		SignedPreKeySignature: signature, ECPreKeyID: 0, ECPreKeyPublic: ecPublic,
		PQPreKeyID: 0xffffffff, PQPreKeyPublic: pqPublic, PQPreKeySignature: signature, Classification: "ordinary",
	}
	fields, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := append(bytes.TrimSuffix(fields, []byte(`,"signature":""}`)), '}')
	input, err := json.Marshal(struct {
		Fields  json.RawMessage `json:"fields"`
		SeedHex string          `json:"seedHex"`
	}{unsigned, hex.EncodeToString(signer.device.Seed())})
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), node, filepath.Join("..", "client", "windows", "tests", "dm-signal-prekey-interop.cjs"))
	hideWindow(command)
	command.Stdin = bytes.NewReader(input)
	raw, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := readRelaySignalPreKeyProof(raw)
	if err != nil {
		t.Fatal(err)
	}
	expected.Signature = proof.Signature
	if proof != expected || verifyRelaySignalPreKey(proof, stored, now) != nil {
		t.Fatal("Node proof failed exact Go verification")
	}
	for _, malformed := range [][]byte{
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		bytes.Replace(raw, []byte(`"ecPreKeyId":0`), []byte(`"ecPreKeyId":null`), 1),
		bytes.Replace(raw, []byte(`"relayId":`), []byte(`"relayID":`), 1),
		append(bytes.Clone(raw), []byte("{}")...),
	} {
		if _, err := readRelaySignalPreKeyProof(malformed); err == nil {
			t.Fatal("ambiguous or malformed prekey proof accepted")
		}
	}
	proof.RegistrationID--
	if verifyRelaySignalPreKey(proof, stored, now) == nil {
		t.Fatal("changed registration ID accepted with unchanged signature")
	}
	if verifyRelaySignalPreKey(expected, stored, time.UnixMilli(expected.ExpiresAtMS)) == nil {
		t.Fatal("expired prekey publication accepted")
	}
}
