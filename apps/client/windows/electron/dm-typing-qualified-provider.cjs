'use strict';

const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { createLiveTypingPulse } = require('./dm-typing-live-pulse.cjs');
const { openRelayTypingHTTPS } = require('./dm-typing-live-https.cjs');
const { exactScope } = require('./dm-typing-mutual-control.cjs');
const { readTypingControlProgressFromTransaction } = require('./dm-typing-mutual-writer.cjs');
const { readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');

const hex = /^[a-f0-9]{64}$/;

// Private main-process boundary for one already qualified direction. It
// neither creates a session nor promotes a local active session to mutual.
async function openQualifiedTypingPair({ api, storage, audience, lease, local, peer, pinnedIdentity,
  scope: scopeInput, qualificationDigest, signal, ordinaryIdle, now = Date.now, openHTTPS = openRelayTypingHTTPS }) {
  const scope = exactScope(scopeInput);
  const localSends = local?.profileId === scope.senderProfileId && local?.deviceId === scope.senderDeviceId &&
    peer?.profileId === scope.recipientProfileId && peer?.deviceId === scope.recipientDeviceId;
  const localReceives = local?.profileId === scope.recipientProfileId && local?.deviceId === scope.recipientDeviceId &&
    peer?.profileId === scope.senderProfileId && peer?.deviceId === scope.senderDeviceId;
  const context = lease?.context;
  const route = context?.route;
  const options = lease?.transferOptions;
  if ((!localSends && !localReceives) || !hex.test(qualificationDigest) ||
      !api?.PublicKey || !(pinnedIdentity instanceof api.PublicKey) ||
      Buffer.from(pinnedIdentity.serialize()).toString('base64url') !== lease?.pin || !signal || signal.aborted ||
      typeof now !== 'function' || typeof openHTTPS !== 'function' || typeof ordinaryIdle !== 'function' ||
      typeof storage?.transaction !== 'function' || typeof lease?.withCurrent !== 'function' ||
      typeof lease?.requireCurrent !== 'function' ||
      typeof lease?.verifyPair !== 'function' || typeof audience?.requireCurrent !== 'function' ||
      typeof audience?.verifyPair !== 'function' || audience.storage !== storage ||
      audience.episodeId !== scope.conversationId ||
      audience.profileId !== local.profileId || audience.peerId !== peer.profileId ||
      context.kind !== undefined || lease.standby ||
      (context.episodeId !== undefined && context.episodeId !== scope.conversationId) ||
      context.localProfileId !== local.profileId || context.localDeviceId !== local.deviceId ||
      context.peerProfileId !== peer.profileId || context.peerDeviceId !== peer.deviceId ||
      context.friendSinceMs !== audience.friendSinceMs || context.pairRevision !== audience.pairRevision ||
      route?.relayId !== scope.relayId || route.generationId !== scope.generationId ||
      options?.expected?.profileId !== local.profileId || options.expected.deviceId !== local.deviceId ||
      options.expected.relayId !== scope.relayId || options.expected.generationId !== scope.generationId ||
      options.expected.fingerprint !== route.tlsFingerprint || options.origin !== route.origin ||
      typeof options.signChallenge !== 'function' || !Number.isSafeInteger(lease.expiresAtMs) ||
      lease.expiresAtMs <= now() ||
      !Number.isSafeInteger(lease.routeBinding?.sendRevision) ||
      !Number.isSafeInteger(lease.routeBinding?.receiveRevision)) {
    throw new Error('Unqualified live typing route');
  }
  const live = () => !signal.aborted && ordinaryIdle() === true && audience.requireCurrent() === true &&
    lease.requireCurrent() === true && now() < lease.expiresAtMs;
  const operation = localSends ? 'send' : 'receive';
  const authenticatedRoute = readAuthenticatedDirectMailboxRoute(lease.mailbox,
    local.profileId, local.deviceId, operation);
  if (authenticatedRoute?.relayId !== scope.relayId || authenticatedRoute.generationId !== scope.generationId ||
      authenticatedRoute.origin !== route.origin || authenticatedRoute.tlsFingerprint !== route.tlsFingerprint || !live()) {
    throw new Error('Unqualified live typing mailbox');
  }
  const binding = createDMSignalBinding({ api, local, peer: { ...peer, publicKey: pinnedIdentity },
    isolatedTyping: { sessionId: scope.sessionId, conversationId: scope.conversationId,
      phase: 'live', relayId: scope.relayId, generationId: scope.generationId,
      qualificationDigest } });
  async function authorize(tx) {
    if (!live() || await audience.verifyPair(tx) !== true ||
        await lease.verifyPair(tx) !== true || !live()) return false;
    const progress = await readTypingControlProgressFromTransaction(tx, scope, now());
    if (progress.mutualDigest !== qualificationDigest) return false;
    return await binding(tx).hasCurrentSession() && live();
  }
  const qualified = await lease.withCurrent(() => storage.transaction(authorize, () => {
    if (!live()) throw new Error('Live typing authority expired');
  }));
  if (qualified !== true) throw new Error('Live typing qualification unavailable');
  async function withSend(start) {
    if (!live()) throw new Error('Live typing authority expired');
    const accepted = await lease.withCurrent(() => storage.transaction(async tx => {
      if (await authorize(tx) !== true) return false;
      start();
      return true;
    }, () => { if (!live()) throw new Error('Live typing authority expired'); }));
    if (accepted !== true) throw new Error('Live typing authority expired');
  }
  const revision = localSends ? lease.routeBinding.sendRevision : lease.routeBinding.receiveRevision;
  const transport = await openHTTPS({ ...options, route: { ...route, revision },
    withSend, signal });
  if (!live()) { transport.close(); throw new Error('Live typing authority expired'); }
  const pulse = createLiveTypingPulse({ storage, bindTyping: tx => binding(tx), requireCurrent: live,
    authorize, submit: input => transport.send(scope, input, signal), now });
  return Object.freeze({ scope, direction: localSends ? 'send' : 'receive',
    requireCurrent: live,
    async publish() {
      if (!localSends) throw new Error('Live typing direction unavailable');
      if (!live()) throw new Error('Live typing authority expired');
      // The receiver may still be registering its short-lived waiter. Retry
      // only the challenge lookup: no Signal packet or loss-budget slot has
      // been created yet. A pulse itself is never retried after handoff.
      let challenge;
      for (let attempt = 0; attempt < 4; attempt++) {
        try {
          challenge = await transport.challenge(scope, signal);
          break;
        } catch (error) {
          if (error?.code !== 'DM_RELAY_MAILBOX_DENIED' || attempt === 3 || !live()) throw error;
          await new Promise(resolve => setTimeout(resolve, [25, 75, 150][attempt]));
          if (!live()) throw new Error('Live typing authority expired');
        }
      }
      if (!live()) throw new Error('Live typing authority expired');
      return pulse.send(scope, challenge);
    },
    async receiveOnce() {
      if (!localReceives) throw new Error('Live typing direction unavailable');
      if (!live()) throw new Error('Live typing authority expired');
      const waited = await transport.wait(scope, signal);
      try {
        if (!live()) throw new Error('Live typing authority expired');
        return await pulse.receive(scope, waited.address, waited.challenge, waited.ciphertext);
      } finally { waited.ciphertext.fill(0); }
    },
    close: transport.close,
  });
}

module.exports = { openQualifiedTypingPair };
