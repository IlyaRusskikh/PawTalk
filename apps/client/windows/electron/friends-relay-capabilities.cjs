'use strict';

const https = require('node:https');
const { openAutomaticRelayTLS } = require('./dm-relay-connection.cjs');
const { relayMailboxWire } = require('./dm-relay-mailbox.cjs');
const { readProposedRelayRoute } = require('./dm-relay-route-proposal.cjs');

const { MailboxAgent, openPinnedMailboxSocket, guardedSend, readMailboxResponse, isShape, mailboxError, requestTimeoutMs } = relayMailboxWire;
const path = '/api/dm/v1/capabilities';
const friendsRelayCapabilityFeatures = Object.freeze(['mailbox', 'direct-consent-issue', 'consent-signal-identity', 'consent-prekey', 'consent-receipt']);
const maxCapabilitiesBytes = 512;

// The trusted caller supplies the exact route from a verified Friends proof
// and keeps its local authority current through the probe. No data from the
// proof, local admission or device identity is sent as HTTP payload.
async function probeFriendsRelayCapabilities({ route, signal, requireCurrent, withSend, openTLS = openAutomaticRelayTLS } = {}) {
  if (!(signal instanceof AbortSignal) || typeof requireCurrent !== 'function' ||
      (withSend !== undefined && typeof withSend !== 'function')) return null;
  const operation = AbortSignal.any([signal, AbortSignal.timeout(requestTimeoutMs)]);
  const current = () => !operation.aborted && requireCurrent() === true;
  const requireLive = () => { if (!current()) throw mailboxError('CLOSED'); };
  let socket;
  let agent;
  let candidateConsent = false;
  try {
    const checked = readProposedRelayRoute(route);
    if (!checked || !current()) return null;
    const { origin, tlsFingerprint, relayId, generationId } = checked;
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
        readMailboxResponse(response, socket, maxCapabilitiesBytes, resolve, reject);
      });
      request.once('socket', actual => { if (actual !== socket) request.destroy(mailboxError('CLOSED')); });
      request.once('upgrade', (_response, upgraded) => { upgraded.destroy(); reject(mailboxError('PROTOCOL')); });
      request.once('error', reject);
      request.once('close', () => reject(mailboxError('CLOSED')));
      request.end();
    }), undefined, withSend, requireLive);
    if (!current() || !isShape(reply, ['version', 'relayId', 'generationId', 'features']) || reply.version !== 1 ||
        reply.relayId !== relayId || reply.generationId !== generationId ||
        !Array.isArray(reply.features) || reply.features.length !== friendsRelayCapabilityFeatures.length ||
        !friendsRelayCapabilityFeatures.every((feature, index) => reply.features[index] === feature)) return null;
    return Object.freeze({ route: checked, version: 1, features: friendsRelayCapabilityFeatures,
      ...(candidateConsent && { candidateConsent: true }) });
  } catch {
    return null;
  } finally {
    agent?.destroy();
    socket?.destroy();
  }
}

module.exports = { probeFriendsRelayCapabilities, friendsRelayCapabilityFeatures };
