'use strict';

const https = require('node:https');
const { maximumRosterChainProofs } = require('../../../../shared/dm-roster-checkpoint.mjs');
const { openAutomaticRelayTLS } = require('./dm-relay-connection.cjs');
const { relayMailboxWire } = require('./dm-relay-mailbox.cjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');

const { MailboxAgent, mailboxTarget, openPinnedMailboxSocket, guardedSend, readMailboxResponse,
  mailboxError, isShape, hex, requestTimeoutMs } = relayMailboxWire;
const maxProofBytes = 8192;
const maxReplyBytes = (maximumRosterChainProofs + 1) * maxProofBytes + 256;

async function readRelayOwnRoster({ origin, expected, signRead, withSend, signal, openTLS = openAutomaticRelayTLS }) {
  const selected = Object.freeze({ ...expected });
  const { profileId, deviceId, grantId, knownRevision, knownHead } = selected;
  const target = mailboxTarget(origin, { ...selected, rosterHead: knownHead });
  if (![profileId, deviceId, knownHead].every(value => hex(value, 64)) ||
      !Number.isSafeInteger(knownRevision) || knownRevision < 1 || !validRelayPublicationGrant(grantId) ||
      typeof signRead !== 'function' || typeof withSend !== 'function' || typeof openTLS !== 'function' ||
      (signal !== undefined && !(signal instanceof AbortSignal))) throw mailboxError('INVALID');
  const timeout = AbortSignal.timeout(requestTimeoutMs);
  const operation = signal ? AbortSignal.any([signal, timeout]) : timeout;
  const requireLive = () => { if (operation.aborted) throw mailboxError('CLOSED'); };
  requireLive();
  const socket = await openPinnedMailboxSocket(origin, target, selected, operation, openTLS);
  const agent = new MailboxAgent(socket);
  socket.on('error', () => socket.destroy());
  try {
    const signature = await signRead({ socket, expected: selected, signal: operation });
    if (typeof signature !== 'string' || signature.length !== 86 ||
        Buffer.from(signature, 'base64url').toString('base64url') !== signature) throw mailboxError('DENIED');
    const body = Buffer.from(JSON.stringify({ op: 'getOwnRoster', profileId, deviceId, grantId, knownRevision, knownHead, signature }));
    const headers = { 'Content-Type': 'application/json', 'Content-Length': String(body.length) };
    const reply = await guardedSend(() => new Promise((resolve, reject) => {
      const request = https.request(new URL('/api/dm/v1/mailbox', target), {
        method: 'POST', agent, headers, maxHeaderSize: 8192, signal: operation,
      }, response => readMailboxResponse(response, socket, maxReplyBytes, resolve, reject, true));
      request.once('socket', actual => { if (actual !== socket) request.destroy(mailboxError('CLOSED')); });
      request.once('upgrade', () => reject(mailboxError('PROTOCOL')));
      request.once('error', error => reject(mailboxError(error.code?.startsWith('HPE_') ? 'PROTOCOL' : 'CLOSED')));
      request.end(body);
    }), undefined, withSend, requireLive);
    requireLive();
    if (!isShape(reply, ['roster', 'chain']) || !Array.isArray(reply.chain) || reply.chain.length > maximumRosterChainProofs ||
        ![reply.roster, ...reply.chain].every(proof => proof?.version === 2 &&
          Buffer.byteLength(JSON.stringify(proof)) <= maxProofBytes)) throw mailboxError('PROTOCOL');
    return reply;
  } finally {
    agent.destroy();
    socket.destroy();
  }
}

module.exports = { readRelayOwnRoster };
