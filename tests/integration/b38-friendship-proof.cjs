// Installed Linux B38 route QA only. The opaque first-contact bytes below are
// transport fixtures, not a Signal conversation or accepted friendship.
// Client-side friendship/episode and SQLCipher gates are qualified separately.
const assert = require('node:assert/strict');
const { createHash, createPrivateKey, randomBytes } = require('node:crypto');
const https = require('node:https');
const { spawnSync } = require('node:child_process');
const { readFileSync, writeFileSync, renameSync } = require('node:fs');
const { join } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { makeClient, credentialsAt, withTemporaryRelayAddress } = require('./b38-enrollment.cjs');
const { FriendsIdentity } = require('../../apps/client/windows/electron/friends-identity.cjs');
const { FriendsDeviceIdentity, friendsDeviceCredentialSlot } = require('../../apps/client/windows/electron/friends-device-identity.cjs');
const { DMRosterCheckpointStore } = require('../../apps/client/windows/electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../../apps/client/windows/electron/dm-roster-reader.cjs');
const { openRelayMailbox } = require('../../apps/client/windows/electron/dm-relay-mailbox.cjs');
const { signFriendsSignalPreKeyProof } = require('../../apps/client/windows/electron/friends-signal-prekey.cjs');
const { signFriendsSignalIdentityProof } = require('../../apps/client/windows/electron/friends-signal-identity.cjs');
const { verifyCommonCommunityStoredReply } = require('../../apps/client/windows/electron/friends-common-community-stored-proof.cjs');

const id = () => randomBytes(32).toString('hex');
const digest = value => createHash('sha256').update(value).digest('hex');
const guard = { withSend: start => start() };
const statePath = input => input.ownerFile + '.b38-route-state.json';
const confirmedHostRevision = new WeakMap();
const hostPaused = error => ['DM_RELAY_MAILBOX_BUSY', 'DM_RELAY_MAILBOX_UNAVAILABLE'].includes(error?.code);

function consentIssueWindow(offer, requestExpiresAtMs, nowMs = Date.now()) {
  if (!Number.isSafeInteger(offer?.challengeExpiresAtMs) ||
      !Number.isSafeInteger(offer?.routeExpiresAtMs) ||
      !Number.isSafeInteger(requestExpiresAtMs) || !Number.isSafeInteger(nowMs)) {
    throw new Error('B38 QA consent issue window invalid');
  }
  return { challengeRemainingMs: offer.challengeExpiresAtMs - nowMs,
    requestRemainingMs: requestExpiresAtMs - nowMs,
    routeRemainingMs: offer.routeExpiresAtMs - nowMs };
}

function observeHostSuccessor(input, afterRevision) {
  const request = { hostDirectory: input.hostDirectory, hostCommandRevision: afterRevision,
    hostImage: input.hostImage, hostProtocol: input.hostProtocol,
    hostContainerID: input.hostContainerID, project: input.project,
    relayId: input.relayId, generationId: input.generationId };
  const result = spawnSync('python3', [join(__dirname, 'b38-host-successor.py')], {
    input: JSON.stringify(request), encoding: 'utf8', timeout: 3000, maxBuffer: 4096,
  });
  if (result.status !== 0 || result.error) throw new Error('B38 Host successor observation failed');
  let observed;
  try { observed = JSON.parse(result.stdout); } catch { throw new Error('B38 Host successor response invalid'); }
  if (observed?.status === 'invalid' || !['pending', 'ready'].includes(observed?.status)) {
    const stage = ['identity', 'journal', 'image', 'snapshot', 'scope', 'successor'].includes(observed?.stage)
      ? observed.stage : 'binding';
    throw new Error('B38 Host successor is untrusted (' + stage + ')');
  }
  if (observed.status === 'ready' && (!Number.isSafeInteger(observed.revision) ||
      observed.revision <= afterRevision)) throw new Error('B38 Host successor revision invalid');
  return observed;
}

async function waitForHostSuccessor(input, afterRevision, deadline, observe = observeHostSuccessor,
  pause = delay, clock = Date.now) {
  while (clock() < deadline) {
    const observed = observe(input, afterRevision);
    if (observed.status === 'ready') return observed.revision;
    if (observed.status !== 'pending') throw new Error('B38 Host successor is untrusted');
    await pause(250);
  }
  throw new Error('B38 Host successor did not qualify before route retry');
}

// Diagnostic is deliberately limited to response shape. A real friend code,
// credential, URL or response body must never enter the installed QA log.
async function inspectIssuedCodeResponse(work) {
  const original = https.request;
  let observed = 'no issue-code response';
  const trace = [];
  https.request = function (...args) {
    let operation = '';
    const callbackIndex = args.findLastIndex(value => typeof value === 'function');
    if (callbackIndex >= 0) {
      const callback = args[callbackIndex];
      args[callbackIndex] = function (response) {
        const label = ['begin', 'finish', 'issueFriendCode'].includes(operation) ? operation : 'other';
        if (trace.length < 12) trace.push(`${label}:${response.statusCode}`);
        if (operation === 'issueFriendCode') {
          observed = JSON.stringify({ status: response.statusCode,
            contentType: response.headers['content-type'] ?? null, body: 'not read' });
          const chunks = [];
          let size = 0;
          response.on('data', chunk => {
            size += chunk.length;
            if (size <= 4096) chunks.push(chunk);
          });
          response.once('end', () => {
            let shape = { bytes: size, body: 'non-json' };
            if (size <= 4096) {
              try {
                const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
                shape = { bytes: size, keys: Object.keys(body).sort(),
                  codeLength: typeof body.friendCode === 'string' ? body.friendCode.length : null,
                  expiryType: typeof body.expiresAtMs };
              } catch {}
            }
            observed = JSON.stringify({ status: response.statusCode,
              contentType: response.headers['content-type'] ?? null, ...shape });
          });
        }
        return callback(response);
      };
    }
    const request = original.apply(this, args);
    request.once('error', error => {
      const label = ['begin', 'finish', 'issueFriendCode'].includes(operation) ? operation : 'other';
      if (trace.length < 12) trace.push(`${label}:error:${typeof error.code === 'string' ? error.code : 'unknown'}`);
    });
    const end = request.end;
    request.end = function (body, ...rest) {
      if (body && typeof body !== 'function') {
        try { operation = JSON.parse(Buffer.from(body).toString('utf8')).op; } catch {}
      }
      return end.call(this, body, ...rest);
    };
    return request;
  };
  try { return await work(); }
  catch (error) { throw new Error(`${error.message}; safe response metadata: ${observed}; operation trace: ${trace.join(',')}`, { cause: error }); }
  finally { https.request = original; }
}

function saveState(input, state) {
  const path = statePath(input), temporary = path + '.pending';
  writeFileSync(temporary, JSON.stringify(state), { mode: 0o600 });
  renameSync(temporary, path);
}
function loadState(input) {
  const state = JSON.parse(readFileSync(statePath(input), 'utf8'));
  assert.equal(state.serverId, input.serverId);
  assert.equal(state.relayId, input.relayId);
  assert.equal(state.generationId, input.generationId);
  assert.match(state.requestId, /^[a-f0-9]{64}$/);
  assert.match(state.directConsentDigest, /^[a-f0-9]{64}$/);
  return state;
}

async function deviceKey(file, profileId) {
  // This is a disposable QA credential file. The key stays in this process;
  // the helper returns only status and never serializes it to stdout.
  const raw = await credentialsAt(file, { mustExist: true }).load(friendsDeviceCredentialSlot(profileId));
  const stored = JSON.parse(raw);
  assert.equal(stored.profileId, profileId);
  const der = Buffer.from(stored.privateKey, 'base64url');
  try { return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }); }
  finally { der.fill(0); }
}

async function participant(input, side) {
  const info = input[side];
  const file = side === 'first' ? input.ownerFile : input.guestFile;
  const { client: membership, fingerprint, approvedOrigin, openTLS } =
    makeClient(file, { ...input, phase: 'enroll' }, { mustExist: true });
  assert.ok(approvedOrigin && openTLS);
  const record = (await membership.registry()).find(item => item.serverId === input.serverId);
  assert.ok(record);
  const oldSession = await membership.openStoredProtectedRuntime(input.serverId);
  const route = { origin: approvedOrigin, relayId: input.relayId,
    generationId: input.generationId, tlsFingerprint: fingerprint };
  const withCurrentCommunity = work => membership.withCurrentFriendsRelayCommunity({ route,
    serverId: input.serverId, cutoverDigest: input.cutoverDigest,
    anchorDigest: oldSession.policyTrust.anchorDigest }, work);
  const credentials = membership.credentials;
  const identity = new FriendsIdentity(credentials);
  const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  const root = await identity.get();
  const device = await devices.get(root.profileId);
  assert.equal(root.profileId, info.friendsProfileId);
  assert.equal(device.deviceId, info.friendsDeviceId);
  const rosterProof = await rosters.readStoredProof({ localProfileId: root.profileId,
    pinnedRoot: root.profileKey, nowMs: Date.now() });
  assert.equal(rosterProof?.record?.expiresAtMs > Date.now() + 5000, true,
    'installed signed roster has less than five seconds left');
  return { info, file, membership, fingerprint, approvedOrigin, openTLS, record, route,
    openConnection: async () => {
      const connection = await membership.openFriendsRelayCommunity({ route,
        serverId: input.serverId, requireCurrent: () => true, withSend: withCurrentCommunity });
      assert.ok(connection);
      return connection;
    }, identity, devices, rosters, rosterExpiresAtMs: rosterProof.record.expiresAtMs };
}

async function mailboxAction(input, party, work, { denied = false, allowClosed = false } = {}) {
  const expected = { relayId: input.relayId, generationId: input.generationId,
    profileId: party.info.friendsProfileId, deviceId: party.info.friendsDeviceId,
    rosterHead: party.info.friendsRosterHead, scopes: 15, fingerprint: party.fingerprint };
  const deadline = Date.now() + 55_000;
  let baseline = confirmedHostRevision.get(input) ?? input.hostCommandRevision;
  if (!Number.isSafeInteger(baseline) || baseline < 1) throw new Error('B38 Host command revision required');
  while (Date.now() < deadline) {
    const signal = AbortSignal.timeout(12_000);
    let mailbox;
    try {
      mailbox = await openRelayMailbox({ origin: party.approvedOrigin, expected,
        signal, openTLS: party.openTLS,
        signChallenge: fields => party.devices.signRelayChallenge({ ...fields, clock: Date.now }) });
      const result = await work(mailbox, { ...guard, signal });
      if (denied) throw new Error('B38 route unexpectedly accepted a denied proof');
      const observed = observeHostSuccessor(input, baseline);
      if (observed.status === 'ready') baseline = observed.revision;
      confirmedHostRevision.set(input, baseline);
      return result;
    } catch (error) {
      if (denied && error?.code === 'DM_RELAY_MAILBOX_DENIED') return null;
      if (allowClosed && hostPaused(error)) return null;
      if (!hostPaused(error)) throw error;
      // Only a new, independently checked Host OPEN for this exact Server
      // process can authorize a bounded retry of the same saved action.
      await waitForHostSuccessor(input, baseline, deadline);
      await delay(250);
    } finally { mailbox?.close(); }
  }
  throw new Error('B38 route did not recover exact successor OPEN within 55 seconds');
}

async function establishRoute(input, first, second) {
  let stage = 'prepare-prekey';
  try {
  const requestId = id();
  const expiresAtMs = Math.min(Date.now() + 45_000,
    first.rosterExpiresAtMs - 1000, second.rosterExpiresAtMs - 1000);
  assert.ok(expiresAtMs > Date.now() + 5000, 'first-contact roster window too short');
  const sample = length => Buffer.concat([Buffer.from([length === 1569 ? 0x08 : 0x05]),
    randomBytes(length - 1)]).toString('base64url');
  const recipientKey = await deviceKey(second.file, second.info.friendsProfileId);
  const prekey = signFriendsSignalPreKeyProof({ devicePrivateKey: recipientKey,
    relayId: input.relayId, generationId: input.generationId,
    profileId: second.info.friendsProfileId, deviceId: second.info.friendsDeviceId,
    rosterHead: second.info.friendsRosterHead, expiresAtMs,
    registrationId: 21, signalPublicKey: sample(33), signedPreKeyId: 2,
    signedPreKeyPublic: sample(33), signedPreKeySignature: randomBytes(64).toString('base64url'),
    ecPreKeyId: 3, ecPreKeyPublic: sample(33), pqPreKeyId: 4,
    pqPreKeyPublic: sample(1569), pqPreKeySignature: randomBytes(64).toString('base64url'),
    classification: 'ordinary' });
  stage = 'publish-prekey';
  await mailboxAction(input, second, (box, send) => box.publishSignalPreKey(prekey, send));
  const codeId = id();
  stage = 'issue-code';
  const code = await inspectIssuedCodeResponse(() =>
    mailboxAction(input, second, (box, send) => box.issueFriendCode(codeId, send)));
  stage = 'claim-prekey';
  const claimed = await mailboxAction(input, first, (box, send) => box.claimSignalPreKey({
    recipientId: second.info.friendsProfileId, recipientDeviceId: second.info.friendsDeviceId,
    requestId, friendCode: code.friendCode }, send));
  assert.deepEqual(claimed, prekey);
  const requesterKey = await deviceKey(first.file, first.info.friendsProfileId);
  const senderProof = signFriendsSignalIdentityProof({ devicePrivateKey: requesterKey,
    profileId: first.info.friendsProfileId, deviceId: first.info.friendsDeviceId,
    rosterHead: first.info.friendsRosterHead, signalPublicKey: sample(33) });
  const requestCiphertext = Buffer.from('opaque B38 route-only first-contact request');
  stage = 'submit-friend';
  await mailboxAction(input, first, (box, send) => box.submitDeviceFriendRequest({
    recipientId: second.info.friendsProfileId, recipientDeviceId: second.info.friendsDeviceId,
    requestId, friendCode: code.friendCode, expiresAtMs,
    ciphertext: requestCiphertext, senderProof }, send));
  stage = 'fetch-friend';
  const delivered = await mailboxAction(input, second, (box, send) => box.fetchFriendRequest({
    senderId: first.info.friendsProfileId, requestId }, send));
  assert.deepEqual(delivered.ciphertext, requestCiphertext);
  stage = 'ack-friend';
  await mailboxAction(input, second, (box, send) => box.acknowledgeFriendRequest({
    senderId: first.info.friendsProfileId, requestId, digest: digest(requestCiphertext) }, send));
  const responseCiphertext = Buffer.from('opaque B38 route-only first-contact response');
  stage = 'submit-resolution';
  await mailboxAction(input, second, (box, send) => box.submitFriendResolution({
    requesterId: first.info.friendsProfileId, requestId, expiresAtMs,
    ciphertext: responseCiphertext }, send));
  stage = 'fetch-resolution';
  const response = await mailboxAction(input, first, (box, send) => box.fetchFriendResolution({ requestId }, send));
  assert.deepEqual(response.ciphertext, responseCiphertext);
  stage = 'ack-resolution';
  await mailboxAction(input, first, (box, send) => box.acknowledgeFriendResolution({
    requestId, digest: digest(responseCiphertext) }, send));
  const issue = { requesterId: first.info.friendsProfileId, requestId };
  stage = 'issue-first-consent';
  const offerFirst = await mailboxAction(input, first, (box, send) => box.issueDirectConsent({
    ...issue, includeRouteExpiry: true }, send));
  stage = 'issue-second-consent';
  const beforeSecond = consentIssueWindow(offerFirst, expiresAtMs);
  if (beforeSecond.challengeRemainingMs <= 0 || beforeSecond.requestRemainingMs <= 0) {
    throw new Error('first consent offer expired before second device: ' + JSON.stringify(beforeSecond));
  }
  let offerSecond;
  try {
    offerSecond = await mailboxAction(input, second, (box, send) => box.issueDirectConsent({
      ...issue, includeRouteExpiry: true }, send));
  } catch (error) {
    if (error?.code !== 'DM_RELAY_MAILBOX_DENIED') throw error;
    throw new Error('second device consent issue denied with window ' +
      JSON.stringify(consentIssueWindow(offerFirst, expiresAtMs)), { cause: error });
  }
  assert.equal(offerFirst.digest, offerSecond.digest);
  assert.equal(offerFirst.challengeExpiresAtMs, offerSecond.challengeExpiresAtMs);
  assert.equal(offerFirst.routeExpiresAtMs, offerSecond.routeExpiresAtMs);
  stage = 'confirm-first-consent';
  const firstVote = await mailboxAction(input, first, (box, send) => box.confirmDirectConsent({ digest: offerFirst.digest }, send));
  assert.equal(firstVote.committed, false);
  stage = 'confirm-second-consent';
  const secondVote = await mailboxAction(input, second, (box, send) => box.confirmDirectConsent({ digest: offerFirst.digest }, send));
  assert.equal(secondVote.committed, true);
  const state = { serverId: input.serverId, relayId: input.relayId,
    generationId: input.generationId, requestId, directConsentDigest: offerFirst.digest,
    firstRevision: 0, secondRevision: 0 };
  saveState(input, state);
  return state;
  } catch (error) {
    throw new Error(`B38 QA ${stage}: ${error?.message ?? String(error)}`, { cause: error });
  }
}

async function recordConsent(input, owner, peer, side, state, revision, consentState) {
  const active = consentState === 'active';
  const issuedAtMs = Date.now();
  const expiresAtMs = Math.min(issuedAtMs + 45_000,
    owner.rosterExpiresAtMs - 1000,
    Number.isSafeInteger(owner.connection.expiresAt) ? owner.connection.expiresAt - 1000 : 0);
  assert.ok(expiresAtMs > issuedAtMs + 5000, 'current Community session too short for signed consent');
  const action = { version: 1, serverId: input.serverId, cutoverDigest: input.cutoverDigest,
    relayId: input.relayId, generationId: input.generationId,
    ownerFriendsProfileId: owner.info.friendsProfileId,
    peerFriendsProfileId: peer.info.friendsProfileId,
    friendsDeviceId: owner.info.friendsDeviceId, friendsRosterHead: owner.info.friendsRosterHead,
    communityProfileId: owner.info.communityProfileId,
    communityDeviceId: active ? owner.info.communityDeviceId : '',
    grantId: active ? owner.info.grantId : '', purpose: 'shared-community-card-v1',
    state: consentState, revision, issuedAtMs, expiresAtMs,
    friendsSignature: '', communitySignature: '' };
  action.friendsSignature = await owner.devices.signSharedCommunityConsent({ action,
    rosters: owner.rosters, requireCurrent: () => true });
  assert.ok(action.friendsSignature);
  if (active) {
    action.communitySignature = await owner.membership.signSharedCommunityConsent({
      connection: owner.connection, action, requireCurrent: () => true });
    assert.ok(action.communitySignature);
  }
  const reply = await mailboxAction(input, owner, (box, send) => box.recordSharedCommunityConsent(action, send));
  assert.equal(reply.revision, revision);
  state[side + 'Revision'] = revision;
  saveState(input, state);
}

async function prove(input, first, second, state, denied = false, allowClosed = false) {
  const policy = await first.membership.readProtectedPolicyAttestation(first.connection);
  assert.ok(policy);
  const parties = [first, second].sort((a, b) => a.info.friendsProfileId.localeCompare(b.info.friendsProfileId));
  const named = party => ({ ...party.info, signature: '' });
  const request = { serverId: input.serverId, cutoverDigest: input.cutoverDigest,
      relayId: input.relayId, generationId: input.generationId,
      policyRevision: policy.revision, policyDigest: policy.digest,
      nonce: id(), expiresAtMs: Date.now() + 4_000,
      first: named(parties[0]), second: named(parties[1]) };
  const storedRequest = { version: 3, request,
      firstRevision: state[parties[0] === first ? 'firstRevision' : 'secondRevision'],
      secondRevision: state[parties[1] === first ? 'firstRevision' : 'secondRevision'] };
  assert.ok(storedRequest.firstRevision && storedRequest.secondRevision);
  const reply = await mailboxAction(input, first,
    (box, send) => box.proveCommonCommunityV3(storedRequest, send), { denied, allowClosed });
  if (denied) return;
  assert.equal(verifyCommonCommunityStoredReply({ storedRequest,
    proof: reply.proof, hostAttestation: reply.hostAttestation,
    pinnedHostKey: Buffer.from(input.hostPublicKey, 'base64url'),
    expectedScope: { project: input.project, serverId: input.serverId,
      cutoverDigest: input.cutoverDigest, relayId: input.relayId,
      generationId: input.generationId }, nowMs: Date.now() }), true);
}

async function run(input) {
  assert.ok(['positive', 'revoke', 'rollback_prepare', 'rollback_assert', 'f8_live'].includes(input.phase));
  assert.notEqual(input.first.friendsProfileId, input.second.friendsProfileId);
  const first = await participant(input, 'first');
  const second = await participant(input, 'second');
  const work = async () => {
    first.connection = await first.openConnection();
    second.connection = await second.openConnection();
    if (input.phase === 'f8_live') {
      for (const party of [first, second]) {
        await mailboxAction(input, party, box => {
          assert.equal(box.supportsDecisionV7HolderLease, true, 'F8 Host issuer is unavailable');
          assert.equal(box.supportsDecisionV7Transfer, false, 'F8 must not offer F7 transfer');
        });
      }
      return { status: 'passed' };
    }
    let state = input.phase === 'positive' ? await establishRoute(input, first, second) : loadState(input);
    if (input.phase === 'positive') {
      await recordConsent(input, first, second, 'first', state, 1, 'active');
      await recordConsent(input, second, first, 'second', state, 1, 'active');
      await prove(input, first, second, state);
    } else if (input.phase === 'revoke') {
      await recordConsent(input, first, second, 'first', state, 2, 'revoked');
      const route = await mailboxAction(input, first,
        (box, send) => box.lookupDirectConsent({ digest: state.directConsentDigest }, send));
      assert.equal(route.active, true, 'revocation must not remove the ordinary direct route');
      await prove(input, first, second, state, true);
    } else if (input.phase === 'rollback_prepare') {
      await recordConsent(input, first, second, 'first', state, 3, 'active');
      await prove(input, first, second, state);
    } else {
      await prove(input, first, second, state, true, true);
    }
    return { status: 'passed' };
  };
  return withTemporaryRelayAddress(first.membership, first.record, input.serverId,
    first.approvedOrigin, () => withTemporaryRelayAddress(second.membership,
      second.record, input.serverId, second.approvedOrigin, work));
}

if (require.main === module) {
  Promise.resolve().then(() => run(JSON.parse(readFileSync(0, 'utf8'))))
    .then(result => process.stdout.write(JSON.stringify(result) + '\n'), error => {
      console.error(error.stack ?? error);
      process.exitCode = 1;
    });
}

module.exports = { inspectIssuedCodeResponse, hostPaused, observeHostSuccessor, waitForHostSuccessor,
  consentIssueWindow, loadState, saveState, run };
