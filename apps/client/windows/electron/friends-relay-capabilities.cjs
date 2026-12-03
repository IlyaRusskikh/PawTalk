'use strict';

const https = require('node:https');
const { openAutomaticRelayTLS, openExplicitLANRelayTLS } = require('./dm-relay-connection.cjs');
const { readExplicitLANRelayOrigin } = require('./friends-local-relay-policy.cjs');
const { relayMailboxWire } = require('./dm-relay-mailbox.cjs');
const { readProposedRelayRoute } = require('./dm-relay-route-proposal.cjs');

const { MailboxAgent, openPinnedMailboxSocket, guardedSend, readMailboxResponse, isShape, mailboxError, requestTimeoutMs } = relayMailboxWire;
const path = '/api/dm/v1/capabilities';
const friendsRelayCapabilityFeatures = Object.freeze(['mailbox', 'direct-consent-issue', 'consent-signal-identity', 'consent-prekey', 'consent-receipt']);
const maxCapabilitiesBytes = 512;

const temporaryRoomProofs = new WeakMap();
const isID = value => typeof value === 'string' && value.length === 64 && /^[a-f0-9]{64}$/.test(value);

async function requestRelayCapabilities({ origin, tlsFingerprint, signal, requireCurrent, withSend, openTLS }) {
  if (!(signal instanceof AbortSignal) || typeof requireCurrent !== 'function' ||
      (withSend !== undefined && typeof withSend !== 'function')) return null;
  const operation = AbortSignal.any([signal, AbortSignal.timeout(requestTimeoutMs)]);
  const current = () => !operation.aborted && requireCurrent() === true;
  const requireLive = () => { if (!current()) throw mailboxError('CLOSED'); };
  let socket;
  let agent;
  let candidateConsent = false;
  let temporaryEnrollment = false;
  try {
    if (!current()) return null;
    const url = new URL(path, origin);
    socket = await openPinnedMailboxSocket(origin, url, { fingerprint: tlsFingerprint }, operation, openTLS);
    if (!current()) return null;
    agent = new MailboxAgent(socket);
    socket.on('error', () => socket.destroy());
    const reply = await guardedSend(() => new Promise((resolve, reject) => {
      const request = https.request(url, {
        method: 'GET', agent, signal: operation, maxHeaderSize: 4096,
        headers: { Accept: 'application/json', Connection: 'close' },
      }, response => {
        if (response.statusCode !== 200 || response.headersDistinct['content-type']?.length !== 1) {
          reject(mailboxError('PROTOCOL'));
          return;
        }
        const consent = response.headersDistinct['pawtalk-route-candidate-consent'];
        candidateConsent = consent?.length === 1 && consent[0] === '1';
        const temporary = response.headersDistinct['pawtalk-temporary-room-enrollment'];
        temporaryEnrollment = temporary?.length === 1 && temporary[0] === '1';
        readMailboxResponse(response, socket, maxCapabilitiesBytes, resolve, reject);
      });
      request.once('socket', actual => { if (actual !== socket) request.destroy(mailboxError('CLOSED')); });
      request.once('upgrade', (_response, upgraded) => { upgraded.destroy(); reject(mailboxError('PROTOCOL')); });
      request.once('error', reject);
      request.once('close', () => reject(mailboxError('CLOSED')));
      request.end();
    }), undefined, withSend, requireLive);
    if (!current() || !isShape(reply, ['version', 'relayId', 'generationId', 'features']) || reply.version !== 1 ||
        !isID(reply.relayId) || !isID(reply.generationId) ||
        !Array.isArray(reply.features) || reply.features.length !== friendsRelayCapabilityFeatures.length ||
        !friendsRelayCapabilityFeatures.every((feature, index) => reply.features[index] === feature)) return null;
    return { relayId: reply.relayId, generationId: reply.generationId, candidateConsent, temporaryEnrollment };
  } catch {
    return null;
  } finally {
    agent?.destroy();
    socket?.destroy();
  }
}

// Automatic capabilities remain restricted to the exact public route in a verified Friends proof.
async function probeFriendsRelayCapabilities({ route, signal, requireCurrent, withSend, openTLS = openAutomaticRelayTLS } = {}) {
  const checked = readProposedRelayRoute(route);
  if (!checked) return null;
  const result = await requestRelayCapabilities({ ...checked, signal, requireCurrent, withSend, openTLS });
  if (!result || result.relayId !== checked.relayId || result.generationId !== checked.generationId) return null;
  return Object.freeze({ route: checked, version: 1, features: friendsRelayCapabilityFeatures,
    ...(result.candidateConsent && { candidateConsent: true }) });
}

// Called only by the explicit joined-Community enrollment action. This
// anonymous check discovers a generation without disclosing any identity.
async function probeTemporaryRoomEnrollment({ origin, tlsFingerprint, signal, requireCurrent, withSend,
  openTLS = openExplicitLANRelayTLS } = {}) {
  if (!readExplicitLANRelayOrigin(origin) || !isID(tlsFingerprint)) return null;
  const result = await requestRelayCapabilities({ origin, tlsFingerprint, signal, requireCurrent, withSend, openTLS });
  if (!result?.temporaryEnrollment) return null;
  const proof = Object.freeze({ origin, tlsFingerprint, relayId: result.relayId, generationId: result.generationId });
  temporaryRoomProofs.set(proof, () => !signal.aborted && requireCurrent() === true);
  return proof;
}

function readTemporaryRoomEnrollmentProof(proof, origin, tlsFingerprint) {
  return temporaryRoomProofs.get(proof)?.() === true && proof.origin === origin && proof.tlsFingerprint === tlsFingerprint ? proof : null;
}

module.exports = { probeFriendsRelayCapabilities, friendsRelayCapabilityFeatures,
  probeTemporaryRoomEnrollment, readTemporaryRoomEnrollmentProof };
