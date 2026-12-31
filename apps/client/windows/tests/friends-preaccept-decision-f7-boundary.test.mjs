import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import decision from '../electron/friends-preaccept-decision-authority-prototype.cjs';
import { signatureFrame } from '../../../../shared/framing.mjs';

const hex = value => value.repeat(64);
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const device = () => {
  const keys = generateKeyPairSync('ed25519');
  const key = keys.publicKey.export({ format: 'jwk' }).x;
  return { privateKey: keys.privateKey, key, id: createHash('sha256')
    .update(Buffer.from(key, 'base64url')).digest('hex') };
};
const signed = (kind, fields, signer) => ({ ...fields,
  signature: sign(null, decision.prepareShadowDecisionFrame(kind, fields),
    signer.privateKey).toString('base64url') });

test('historical F6 chain cannot be relabeled as a new F7 operation or skip its predecessor', () => {
  const sender = generateKeyPairSync('ed25519');
  const senderRoot = sender.publicKey.export({ format: 'jwk' }).x;
  const senderProfileId = createHash('sha256').update(signatureFrame(
    'pawtalk-friends-profile-id-v1', senderRoot)).digest('hex');
  const first = device();
  const second = device();
  const at = 1_800_000_000_000;
  const scope = { localProfileId: hex('a'), peerProfileId: senderProfileId,
    requestId: hex('c'), requestDigest: hex('d') };
  const request = { version: 2, decisionFloor: 'decision-epoch-v2',
    requestId: scope.requestId, requestDigest: scope.requestDigest,
    senderProfileId, recipientProfileId: scope.localProfileId, senderRoot,
    recipientDeviceId: first.id, recipientDeviceKey: first.key,
    issuedAtMs: at, expiresAtMs: at + 60_000 };
  const genesis = signed('genesis', { version: 1, scope, holderDeviceId: first.id,
    holderDeviceKey: first.key, rosterHead: hex('e'), issuedAtMs: at,
    expiresAtMs: at + 60_000 }, first);
  const intent = signed('transfer', { version: 1, scope, fromEpoch: 1, toEpoch: 2,
    fromDeviceId: first.id, toDeviceId: second.id, toDeviceKey: second.key,
    rosterHead: hex('f'), predecessor: digest(genesis), issuedAtMs: at + 1,
    expiresAtMs: at + 50_000 }, first);
  const record = { version: 1, scope, genesis, transfers: [], pending: intent, closure: null };
  assert.equal(decision.inspectShadowDecisionChainForRequest({ request, record })?.phase, 'transferring');
  const unsignedIntent = { ...intent };
  delete unsignedIntent.signature;

  // An unauthenticated label outside the F6 signature cannot silently
  // convert an old link into a post-migration F7 link.
  assert.equal(decision.inspectShadowDecisionChainForRequest({ request,
    record: { ...record, pending: { ...intent, originProtocol: 7 } } }), null);
  assert.equal(decision.inspectShadowDecisionChainForRequest({ request,
    record: { ...record, pending: signed('transfer', { ...unsignedIntent,
      version: 2, predecessor: digest(genesis) }, first) } }), null);
  assert.equal(decision.inspectShadowDecisionChainForRequest({ request,
    record: { ...record, pending: signed('transfer', { ...unsignedIntent,
      predecessor: hex('0') }, first) } }), null);
});
