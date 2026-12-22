'use strict';

const https = require('node:https');
const { createHash } = require('node:crypto');
const { openAutomaticRelayTLS } = require('./dm-relay-connection.cjs');
const { relayMailboxWire } = require('./dm-relay-mailbox.cjs');
const { decodeToken, exact, positiveTime } = require('./relay-admission-invitation-wire.cjs');

const { MailboxAgent, mailboxTarget, openPinnedMailboxSocket, guardedSend, readMailboxResponse,
  mailboxError, requestTimeoutMs } = relayMailboxWire;
const path = '/api/dm/v1/admission/invitation/redeem';

async function redeemRelayInvitation({ carrier, roster, expected, signRequest, withSend, signal, requireCurrent,
  clock = Date.now, openTLS = openAutomaticRelayTLS, diagnoseHttp }) {
  const { origin, token, inviteId, profileId, relayId, generationId, tlsFingerprint, expiresAtMs } = carrier;
  const secret = decodeToken(token);
  if (!secret) throw mailboxError('INVALID');
  const tokenDigest = createHash('sha256').update(secret).digest('hex');
  secret.fill(0);
  const now = clock();
  const validUntilMs = Math.min(now + requestTimeoutMs * 2, expiresAtMs);
  const selected = Object.freeze({ ...expected, profileId, relayId, generationId, fingerprint: tlsFingerprint, inviteId, tokenDigest, validUntilMs });
  const target = mailboxTarget(origin, selected);
  const timeout = AbortSignal.timeout(requestTimeoutMs);
  const operation = signal ? AbortSignal.any([signal, timeout]) : timeout;
  const requireLive = () => {
    const at = clock();
    if (operation.aborted || requireCurrent() !== true || !positiveTime(at) || at < now || at >= validUntilMs) throw mailboxError('CLOSED');
  };
  requireLive();
  const socket = await openPinnedMailboxSocket(origin, target, selected, operation, openTLS);
  const agent = new MailboxAgent(socket);
  socket.on('error', () => socket.destroy());
  let body;
  try {
    const signature = await signRequest({ socket, expected: selected, proof: roster, signal: operation });
    if (typeof signature !== 'string' || signature.length !== 86 ||
        Buffer.from(signature, 'base64url').toString('base64url') !== signature) throw mailboxError('DENIED');
    body = Buffer.from(JSON.stringify({ relayId, generationId, inviteId, token, deviceId: expected.deviceId, roster, validUntilMs, signature }));
    const headers = { 'Content-Type': 'application/json', 'Content-Length': String(body.length) };
    const reply = await guardedSend(() => new Promise((resolve, reject) => {
      const request = https.request(new URL(path, target), {
        method: 'POST', agent, headers, maxHeaderSize: 8192, signal: operation,
      }, response => {
        try { diagnoseHttp?.(response.statusCode); } catch { /* Diagnostics cannot affect admission. */ }
        readMailboxResponse(response, socket, 1024, resolve, reject);
      });
      request.once('socket', actual => { if (actual !== socket) request.destroy(mailboxError('CLOSED')); });
      request.once('upgrade', () => reject(mailboxError('PROTOCOL')));
      request.once('error', error => reject(mailboxError(error.code?.startsWith('HPE_') ? 'PROTOCOL' : 'CLOSED')));
      request.end(body);
    }), undefined, withSend, requireLive);
    requireLive();
    if (!exact(reply, ['relayId', 'generationId', 'grantId', 'grantExpiresAtMs']) || reply.relayId !== relayId ||
        reply.generationId !== generationId || reply.grantId !== inviteId || !positiveTime(reply.grantExpiresAtMs) ||
        reply.grantExpiresAtMs > carrier.grantExpiresAtMs || reply.grantExpiresAtMs <= clock()) throw mailboxError('PROTOCOL');
    return Object.freeze(reply);
  } finally {
    agent.destroy();
    socket.destroy();
    body?.fill(0);
  }
}

module.exports = { redeemRelayInvitation };
