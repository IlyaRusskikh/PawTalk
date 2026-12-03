'use strict';

const https = require('node:https');
const { Readable } = require('node:stream');
const { openAutomaticRelayTLS, openExplicitLANRelayTLS } = require('./dm-relay-connection.cjs');
const { readTemporaryRoomEnrollmentProof } = require('./friends-relay-capabilities.cjs');

const endpoints = new Map([
  ['/api/config', 'GET'], ['/api/v3/session/challenge', 'GET'], ['/api/v3/session/open', 'POST'],
  ['/api/v3/relay/enrollment/policy', 'GET'], ['/api/v3/relay/enrollment/prepare', 'POST'], ['/api/v3/relay/enrollment/commit', 'POST'],
]);
const unavailable = () => Object.assign(new Error('Friends Relay enrollment unavailable'), { code: 'FRIENDS_RELAY_ENROLLMENT_UNAVAILABLE' });

// Every enrollment request uses the checked socket itself. Acquire it before
// the protected handoff so no DNS lookup or generic agent can later choose a
// different address for the Community credential.
async function fetchCheckedFriendsRelayEnrollment(address, options, { requireCurrent, withSend, temporaryRoom }, openTLS = openAutomaticRelayTLS) {
  const { method, signal, pawtalkTLSFingerprint, headers, body } = options;
  const url = new URL(address);
  const expectedMethod = endpoints.get(url.pathname);
  if (!expectedMethod || expectedMethod !== method || url.href !== url.origin + url.pathname ||
      requireCurrent() !== true) throw unavailable();
  if (temporaryRoom !== undefined && !readTemporaryRoomEnrollmentProof(temporaryRoom, url.origin, pawtalkTLSFingerprint)) throw unavailable();
  const dial = temporaryRoom === undefined ? openTLS : openExplicitLANRelayTLS;
  const { socket, origin } = await dial(url.origin, pawtalkTLSFingerprint, { signal });
  if (origin !== url.origin || signal?.aborted || requireCurrent() !== true) {
    socket.destroy();
    throw unavailable();
  }
  const agent = new https.Agent({ keepAlive: false, maxSockets: 1 });
  const preventUnhandledError = () => socket.destroy();
  socket.on('error', preventUnhandledError);
  let attached = false;
  agent.createConnection = (_options, done) => {
    if (attached || socket.destroyed || !socket.writable) {
      queueMicrotask(() => done(unavailable()));
      return undefined;
    }
    attached = true;
    return socket;
  };

  let pending;
  let open = true;
  let handedOff = false;
  function close() { agent.destroy(); socket.destroy(); }
  async function send() {
    await withSend(() => {
      if (!open || pending || signal?.aborted || requireCurrent() !== true) return;
      pending = new Promise((resolve, reject) => {
        const rejectClosed = () => reject(unavailable());
        const request = https.request(url, { method, agent, signal, headers: {
          ...headers, ...(body !== undefined && { 'Content-Length': Buffer.byteLength(body) }),
        } }, response => {
          request.removeListener('close', rejectClosed);
          if ((temporaryRoom !== undefined && response.socket !== socket) || response.statusCode < 200 ||
              (response.statusCode >= 300 && response.statusCode < 400)) {
            response.destroy();
            reject(unavailable());
            return;
          }
          response.once('close', close);
          const status = response.statusCode;
          const responseHeaders = { get: name => response.headers[name.toLowerCase()] ?? null };
          resolve({ status, ok: status < 300, headers: responseHeaders, body: Readable.toWeb(response) });
        });
        request.once('error', reject);
        request.once('close', rejectClosed);
        request.once('upgrade', (_response, upgradedSocket) => {
          upgradedSocket.destroy();
          rejectClosed();
        });
        request.end(body);
      });
      pending.catch(() => {});
    });
    open = false;
    if (!pending) throw unavailable();
    const response = await pending;
    if (requireCurrent() !== true) {
      await response.body.cancel();
      throw unavailable();
    }
    handedOff = true;
    return response;
  }
  try { return await send(); }
  finally {
    open = false;
    if (!handedOff) close();
  }
}

module.exports = { fetchCheckedFriendsRelayEnrollment };
