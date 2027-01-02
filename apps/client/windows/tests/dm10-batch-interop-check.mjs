// Local QA only. Input contains public Go marker evidence and a Manager Host
// receipt; fixed test bearers are reconstructed here, never exported by Go.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { verifyF8CommittedHolderBatch } = require('../electron/friends-preaccept-f7-holder-lease.cjs');
assert.equal(process.argv.length, 3);
const { fixture, hostPublicKey, artifact } = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const leases = fixture.leases;
const synthetic = [0x75, 0x77].map(byte => Buffer.alloc(32, byte));
const bearerByDigest = new Map(synthetic.map(bytes => [createHash('sha256').update(bytes).digest('hex'),
  bytes.toString('base64url')]));
const holders = leases.map(lease => ({ recipientDeviceId: lease.holder.deviceId,
  clientNonce: lease.clientNonce, opaqueBearer: bearerByDigest.get(lease.capabilityDigest) }));
assert.ok(holders.every(holder => holder.opaqueBearer));
const nowMs = Date.now();
const args = { artifact, pinnedPublicKey: Buffer.from(hostPublicKey, 'base64url'),
  expectedScope: fixture.scope, originalHead: fixture.originalHead,
  committedHead: fixture.committedHead,
  request: { senderProfileId: fixture.requesterId, recipientProfileId: fixture.recipientId,
    requestId: fixture.requestId, requestDigest: fixture.requestDigest },
  clientNonce: 'c'.repeat(64), leases,
  intent: { originalHead: fixture.originalHead, expiresAtMs: leases[0].expiresAtMs, holders }, nowMs };
assert.equal(verifyF8CommittedHolderBatch(args), true, 'Go marker, Manager signature and Client verifier diverged');
assert.equal(verifyF8CommittedHolderBatch({ ...args, artifact: { ...artifact,
  markerDigest: 'f'.repeat(64) } }), false);
assert.equal(verifyF8CommittedHolderBatch({ ...args, leases: leases.slice(0, 1) }), false);
assert.equal(verifyF8CommittedHolderBatch({ ...args, nowMs: artifact.expiresAtMs }), false);
process.stdout.write('PASS exact Go Manager Client committed batch interop\n');
