'use strict';

const https = require('node:https');
const { randomBytes } = require('node:crypto');
const { openAutomaticRelayTLS } = require('./dm-relay-connection.cjs');
const { relayMailboxWire: wire } = require('./dm-relay-mailbox.cjs');
const { exactScope } = require('./dm-typing-mutual-control.cjs');

const mailboxPath = '/api/dm/v1/mailbox';
const typingPath = '/api/dm/v1/typing';
const maxRequestBytes = 8192;
const maxReplyBytes = 8192;
const shortTimeoutMs = 5000;
const waitTimeoutMs = 6000;
const hex32 = /^[a-f0-9]{32}$/;
const hex64 = /^[a-f0-9]{64}$/;

function exactRoute(route, selected) {
  if (!route || route.origin !== selected.origin || route.relayId !== selected.relayId ||
      route.generationId !== selected.generationId || route.tlsFingerprint !== selected.fingerprint ||
      !Number.isSafeInteger(route.revision) || route.revision < 1) {
    throw wire.mailboxError('DENIED');
  }
  return route.revision;
}

function exactAddress(scope, input) {
  if (!input || Object.keys(input).length !== 5 || !hex64.test(input.envelopeId) ||
      input.senderProfileId !== scope.senderProfileId || input.senderDeviceId !== scope.senderDeviceId ||
      input.recipientProfileId !== scope.recipientProfileId || input.recipientDeviceId !== scope.recipientDeviceId) {
    throw wire.mailboxError('INVALID');
  }
  return input.envelopeId;
}

function strictBase64(value) {
  if (typeof value !== 'string' || value.length > Math.ceil(4096 * 4 / 3) + 1) {
    throw wire.mailboxError('PROTOCOL');
  }
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length < 2 || bytes.length > 4096 || bytes.toString('base64') !== value) {
    bytes.fill(0);
    throw wire.mailboxError('PROTOCOL');
  }
  return bytes;
}

function typingFields(scope, revision) {
  return { conversationId: scope.conversationId, senderId: scope.senderProfileId,
    senderDeviceId: scope.senderDeviceId, receiverId: scope.recipientProfileId,
    receiverDeviceId: scope.recipientDeviceId, routeRevision: revision };
}

function exactSelectedScope(input, selected) {
  const scope = exactScope(input);
  if (scope.relayId !== selected.relayId || scope.generationId !== selected.generationId) {
    throw wire.mailboxError('DENIED');
  }
  return scope;
}

// Dedicated authenticated TLS socket. A wait occupies only this connection;
// the caller owns the per-Relay connection budget and current route callback.
async function openRelayTypingHTTPS({ origin, expected, route, signChallenge, withSend,
  signal, openTLS = openAutomaticRelayTLS }) {
  const selected = Object.freeze({ ...expected, origin });
  const target = wire.mailboxTarget(origin, selected);
  if (typeof signChallenge !== 'function' || typeof withSend !== 'function' ||
      typeof openTLS !== 'function' || !Number.isInteger(selected.scopes) ||
      selected.scopes < 1 || selected.scopes > 15 ||
      (signal !== undefined && !(signal instanceof AbortSignal))) {
    throw wire.mailboxError('INVALID');
  }
  exactRoute(route, selected);
  const socket = await wire.openPinnedMailboxSocket(origin, target, selected, signal, openTLS);
  const agent = new wire.MailboxAgent(socket);
  const lifetime = new AbortController();
  let credential;
  let busy = false;
  function close() {
    if (lifetime.signal.aborted) return;
    lifetime.abort();
    credential = undefined;
    signal?.removeEventListener('abort', close);
    agent.destroy();
    socket.destroy();
  }
  socket.on('error', close);
  socket.once('end', close);
  socket.once('close', close);
  signal?.addEventListener('abort', close, { once: true });

  async function exchange(path, payload, authorized, timeoutMs, operationSignal) {
    if (busy || lifetime.signal.aborted || !socket.writable || authorized && !credential) {
      throw wire.mailboxError('CLOSED');
    }
    const body = Buffer.from(JSON.stringify(payload));
    if (!body.length || body.length > maxRequestBytes) throw wire.mailboxError('INVALID');
    const requestSignal = AbortSignal.any([lifetime.signal, AbortSignal.timeout(timeoutMs),
      ...(operationSignal ? [operationSignal] : [])]);
    const headers = { 'Content-Type': 'application/json', 'Content-Length': String(body.length) };
    if (authorized) headers.Authorization = 'Bearer ' + credential;
    const run = () => new Promise((resolve, reject) => {
      const request = https.request(new URL(path, target), {
        method: 'POST', agent, headers, maxHeaderSize: 8192, signal: requestSignal,
      }, response => wire.readMailboxResponse(response, socket, maxReplyBytes, resolve, reject, true));
      request.once('socket', actual => {
        if (actual !== socket) request.destroy(wire.mailboxError('CLOSED'));
      });
      request.once('upgrade', () => reject(wire.mailboxError('PROTOCOL')));
      request.once('error', error => reject(wire.mailboxError(error.code?.startsWith('HPE_') ? 'PROTOCOL' : 'CLOSED')));
      request.end(body);
    });
    busy = true;
    try {
      return await wire.guardedSend(run, undefined, withSend, () => {
        if (requestSignal.aborted || lifetime.signal.aborted || !socket.writable) {
          throw wire.mailboxError('CLOSED');
        }
        exactRoute(route, selected);
      });
    } catch (error) {
      if (error?.code !== 'DM_RELAY_MAILBOX_DENIED' && error?.code !== 'DM_RELAY_MAILBOX_BUSY') close();
      throw error;
    } finally {
      busy = false;
      body.fill(0);
    }
  }

  try {
    const begun = await exchange(mailboxPath, { op: 'begin', profileId: selected.profileId,
      deviceId: selected.deviceId, rosterHead: selected.rosterHead, scopes: selected.scopes },
    false, shortTimeoutMs);
    const challenge = wire.challengeFrom(begun, selected);
    const proof = await signChallenge({ socket, expected: selected, challenge });
    if (!wire.isShape(proof, ['nonce', 'signature']) || proof.nonce !== challenge.nonce ||
        typeof proof.signature !== 'string' || Buffer.from(proof.signature, 'base64url').length !== 64 ||
        Buffer.from(proof.signature, 'base64url').toString('base64url') !== proof.signature) {
      throw wire.mailboxError('PROTOCOL');
    }
    credential = wire.credentialFrom(await exchange(mailboxPath,
      { op: 'finish', nonce: proof.nonce, signature: proof.signature }, false, shortTimeoutMs));
  } catch (error) {
    close();
    throw error;
  }

  return Object.freeze({
    async wait(scopeInput, operationSignal) {
      const scope = exactSelectedScope(scopeInput, selected);
      if (selected.profileId !== scope.recipientProfileId || selected.deviceId !== scope.recipientDeviceId ||
          (selected.scopes & 8) === 0) throw wire.mailboxError('DENIED');
      const challenge = randomBytes(16).toString('hex');
      const reply = await exchange(typingPath, { op: 'wait', ...typingFields(scope, exactRoute(route, selected)),
        challenge }, true, waitTimeoutMs, operationSignal);
      if (!wire.isShape(reply, ['envelopeId', 'ciphertext']) || !hex64.test(reply.envelopeId)) {
        throw wire.mailboxError('PROTOCOL');
      }
      return { challenge, address: { senderProfileId: scope.senderProfileId, senderDeviceId: scope.senderDeviceId,
        recipientProfileId: scope.recipientProfileId, recipientDeviceId: scope.recipientDeviceId,
        envelopeId: reply.envelopeId }, ciphertext: strictBase64(reply.ciphertext) };
    },
    async challenge(scopeInput, operationSignal) {
      const scope = exactSelectedScope(scopeInput, selected);
      if (selected.profileId !== scope.senderProfileId || selected.deviceId !== scope.senderDeviceId ||
          (selected.scopes & 4) === 0) throw wire.mailboxError('DENIED');
      const reply = await exchange(typingPath, { op: 'challenge',
        ...typingFields(scope, exactRoute(route, selected)) }, true, shortTimeoutMs, operationSignal);
      if (!wire.isShape(reply, ['challenge']) || !hex32.test(reply.challenge)) throw wire.mailboxError('PROTOCOL');
      return reply.challenge;
    },
    async send(scopeInput, input, operationSignal) {
      const scope = exactSelectedScope(scopeInput, selected);
      if (selected.profileId !== scope.senderProfileId || selected.deviceId !== scope.senderDeviceId ||
          (selected.scopes & 4) === 0 || !hex32.test(input?.challenge) ||
          !Buffer.isBuffer(input.ciphertext) || input.ciphertext.length < 2 ||
          input.ciphertext.length > 4096) throw wire.mailboxError('DENIED');
      const envelopeId = exactAddress(scope, input.address);
      const reply = await exchange(typingPath, { op: 'pulse',
        ...typingFields(scope, exactRoute(route, selected)), challenge: input.challenge,
        envelopeId, ciphertext: input.ciphertext.toString('base64') }, true, shortTimeoutMs, operationSignal);
      if (!wire.isShape(reply, ['accepted']) || reply.accepted !== true) throw wire.mailboxError('PROTOCOL');
      // Transport acceptance is not recipient cryptographic progress.
      return { attempted: true };
    },
    close,
  });
}

module.exports = { openRelayTypingHTTPS };
