package main

import (
	"encoding/json"
	"os/exec"
	"testing"
)

func TestRelayRosterV2AcceptsActualNodeFrames(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is required for the cross-runtime roster vector")
	}
	// Create the vector using the Client's actual framing functions and fresh,
	// synthetic Ed25519 keys. No private key or credential is returned.
	const script = `
		import { createHash, generateKeyPairSync, sign } from 'node:crypto';
		import { signatureFrame } from '../../shared/framing.mjs';
		import { friendsRosterRecordFrame, friendsRosterWriterFrame } from '../../shared/friends-device-roster.mjs';
		const key = () => generateKeyPairSync('ed25519');
		const pub = pair => pair.publicKey.export({ format: 'jwk' }).x;
		const hash = (...parts) => {
			const digest = createHash('sha256');
			for (const part of parts) digest.update(part);
			return digest.digest('hex');
		};
		const entry = pair => ({deviceId: hash(Buffer.from(pub(pair), 'base64url')), deviceKey: pub(pair)});
		const rootPair = key(), writer = key(), peer = key(), root = pub(rootPair);
		const { deviceId: writerDevice, deviceKey: writerKey } = entry(writer);
		const approval = { writerDevice, writerKey, afterRevision: 0, afterDigest: null, formerAuthority: null,
			validUntilMs: 1800000050000 };
		const approvalFrame = friendsRosterWriterFrame(root, approval);
		const approvalSignature = sign(null, approvalFrame, rootPair.privateKey);
		approval.signature = approvalSignature.toString('base64url');
		const authority = hash(approvalFrame, approvalSignature);
		const devices = [entry(writer), entry(peer)].sort((left, right) => left.deviceId < right.deviceId ? -1 : 1);
		const record = { revision: 1, predecessor: null, expiresAtMs: 1800000040000, devices };
		const recordFrame = friendsRosterRecordFrame(root, authority, record);
		const recordSignature = sign(null, recordFrame, writer.privateKey);
		record.signature = recordSignature.toString('base64url');
		const proof = { version: 2, root, approval, record };
		console.log(JSON.stringify({ proof, authority, head: hash(recordFrame, recordSignature),
			profileId: hash(signatureFrame('pawtalk-friends-profile-id-v1', root)) }));
	`
	output, err := exec.CommandContext(t.Context(), node, "--input-type=module", "-e", script).Output()
	if err != nil {
		t.Fatalf("generate Node roster proof: %v", err)
	}
	var vector struct {
		Proof     relayRosterProof
		Authority string
		Head      string
		ProfileID string
	}
	if err := json.Unmarshal(output, &vector); err != nil {
		t.Fatal(err)
	}
	observed, err := verifyRelayRoster(vector.Proof)
	if err != nil || observed.profileID != vector.ProfileID || observed.head != vector.Head || observed.authority != vector.Authority {
		t.Fatalf("server did not verify the Client's exact signed roster: %v", err)
	}
}
