'use strict';

const https = require('node:https');
const { openAutomaticRelayTLS } = require('./dm-relay-connection.cjs');
const { relayMailboxWire } = require('./dm-relay-mailbox.cjs');
const { readOwnDeviceSyncAuthority } = require('./friends-own-device-sync-authority.cjs');
const { parseFriendsSignalPreKeyProof } = require('./friends-signal-prekey.cjs');

const { MailboxAgent, mailboxTarget, openPinnedMailboxSocket, guardedSend, readMailboxResponse,
  challengeFrom, credentialFrom, sequenceFrom, pendingFrom, envelopeFrom, acknowledgementFrom, mailboxError,
  isShape, hex, timestamp, maxControlBytes, maxPendingPageBytes, requestTimeoutMs } = relayMailboxWire;
const endpoint = '/api/dm/v1/mailbox';
const addressFields = ['senderProfileId', 'senderDeviceId', 'recipientProfileId', 'recipientDeviceId', 'envelopeId'];
const packetFields = ['address', 'expiresAtMs', 'routeRevision'];
const maxPacketBytes = 2048;

async function openOwnDeviceRelaySession({ selected, origin, authority, devices, openTLS, signal, clock, terminalLookup = false }) {
  const content = selected.scopes === 64 || selected.scopes === 128;
  const challengeSigner = content ? devices?.signRelayOwnDeviceContentChallenge : devices?.signRelayOwnDeviceChallenge;
  if (typeof challengeSigner !== 'function' || typeof openTLS !== 'function' ||
      typeof clock !== 'function' || !(signal instanceof AbortSignal) || !authority.current()) throw mailboxError('DENIED');
  const { profileId, deviceId, rosterHead, scopes } = selected;
  const target = mailboxTarget(origin, selected);
  const socket = await openPinnedMailboxSocket(origin, target, selected, signal, openTLS);
  const agent = new MailboxAgent(socket);
  const url = new URL(endpoint, target);
  const lifetime = new AbortController();
  let credential;
  let supportsPreKey = false;
  let supportsSessionRelease = false;
  let busy = false;
  let retiring = false;
  let idle = Promise.resolve();
  let finishRun;
  let releasePromise;
  let readingTerminalResponse = false;

  const requireCurrent = () => !signal.aborted && !lifetime.signal.aborted && !socket.destroyed && authority.current();

  function requireLive(operationSignal) {
    if (!requireCurrent() || operationSignal?.aborted || !socket.writable) throw mailboxError('CLOSED');
  }

  function close() {
    if (lifetime.signal.aborted) return;
    lifetime.abort();
    credential = undefined;
    signal.removeEventListener('abort', close);
    agent.destroy();
    socket.destroy();
  }

  signal.addEventListener('abort', close, { once: true });
  socket.on('error', close);
  function peerClosed() {
    // Let the HTTP parser finish checking the terminal response even if
    // the peer closes as soon as its final response bytes are sent.
    if (!readingTerminalResponse) close();
  }
  socket.once('end', peerClosed);
  socket.once('close', peerClosed);

  async function exchange(payload, limit, operationSignal, terminal) {
    if (payload.op === 'releaseSession') {
      // Releasing a bearer must remain possible after its application grant
      // was revoked; no application operation is authorized by this path.
      if (signal.aborted || lifetime.signal.aborted || !socket.writable) throw mailboxError('CLOSED');
    } else requireLive(operationSignal);
    const body = Buffer.from(JSON.stringify(payload));
    if (body.length > maxControlBytes) throw mailboxError('INVALID');
    const headers = { 'Content-Type': 'application/json', 'Content-Length': String(body.length) };
    if (credential) headers.Authorization = 'Bearer ' + credential;
    if (terminal) {
      headers.Connection = 'close';
      readingTerminalResponse = true;
    }
    const signals = [lifetime.signal, AbortSignal.timeout(requestTimeoutMs)];
    if (operationSignal) signals.push(operationSignal);
    return new Promise((resolve, reject) => {
      const request = https.request(url, {
        method: 'POST', agent, headers, maxHeaderSize: 8192, signal: AbortSignal.any(signals),
      }, response => {
        if (payload.op === 'finish' && response.statusCode === 200) {
          const capability = response.headersDistinct['pawtalk-own-device-sync'];
          if (capability?.length !== 1 || capability[0] !== '1') {
            reject(mailboxError('DENIED'));
            return;
          }
          const preKey = response.headersDistinct['pawtalk-own-device-prekey'];
          supportsPreKey = preKey?.length === 1 && preKey[0] === '1';
          const release = response.headersDistinct['pawtalk-relay-session-release'];
          supportsSessionRelease = release?.length === 1 && release[0] === '1';
        }
        const allowBusy = payload.op === 'begin' || payload.op === 'finish' ||
          payload.op === 'claimOwnDeviceSyncPreKey' || payload.op === 'claimOwnDeviceContentPreKey' ||
          ((payload.op === 'submitOwnDeviceSync' && scopes === 16 ||
            payload.op === 'submitOwnDeviceContent' && scopes === 64) && credential !== undefined);
        readMailboxResponse(response, socket, limit, resolve, reject, allowBusy);
      });
      request.once('socket', actual => {
        if (actual !== socket) request.destroy(mailboxError('CLOSED'));
      });
      request.once('upgrade', (_response, upgraded) => {
        upgraded.destroy();
        reject(mailboxError('PROTOCOL'));
      });
      request.once('error', error => reject(mailboxError(error.code?.startsWith('HPE_') ? 'PROTOCOL' : 'CLOSED')));
      request.end(body);
    });
  }

  async function run(payload, parse, withSend, operationSignal, limit = maxControlBytes) {
    if (typeof withSend !== 'function' || (operationSignal !== undefined && !(operationSignal instanceof AbortSignal))) {
      throw mailboxError('INVALID');
    }
    if (retiring) throw mailboxError('CLOSED');
    if (busy) throw mailboxError('BUSY');
    busy = true;
    idle = new Promise(resolve => { finishRun = resolve; });
    const terminal = terminalLookup && payload.op === 'lookupOwnDeviceSync';
    try {
      const reply = await guardedSend(() => {
        if (authority.temporaryTransport && !authority.holdsCurrent()) throw mailboxError('DENIED');
        return exchange(payload, limit, operationSignal, terminal);
      }, undefined, withSend, () => requireLive(operationSignal));
      const result = await authority.withCurrent(() => {
        if (terminal) {
          if (lifetime.signal.aborted || signal.aborted || operationSignal?.aborted || authority.current() !== true) {
            throw mailboxError('CLOSED');
          }
        } else {
          requireLive(operationSignal);
        }
        return { value: parse(reply) };
      });
      if (!result) throw mailboxError('DENIED');
      return result.value;
    } catch (error) {
      if (error?.code === 'DM_RELAY_MAILBOX_CLOSED' || error?.code === 'DM_RELAY_MAILBOX_PROTOCOL' ||
          (credential !== undefined && error?.code === 'DM_RELAY_MAILBOX_DENIED')) close();
      throw error;
    } finally {
      busy = false;
      finishRun();
    }
  }

  function release() {
    if (releasePromise) return releasePromise;
    retiring = true;
    releasePromise = (async () => {
      try {
        await idle;
        if (!supportsSessionRelease || lifetime.signal.aborted) return false;
        const reply = await exchange({ op: 'releaseSession' }, maxControlBytes);
        if (!isShape(reply, ['released']) || reply.released !== true) throw mailboxError('PROTOCOL');
        return true;
      } catch {
        return false;
      } finally {
        close();
      }
    })();
    return releasePromise;
  }

  const handshakeSend = start => authority.withCurrent(start);
  try {
    const challenge = await run({ op: 'begin', profileId, deviceId, rosterHead, scopes },
      reply => challengeFrom(reply, selected), handshakeSend);
    const proof = await challengeSigner.call(devices, { socket, expected: selected, challenge, clock });
    if (!isShape(proof, ['nonce', 'signature']) || proof.nonce !== challenge.nonce ||
        typeof proof.signature !== 'string' || proof.signature.length !== 86 ||
        Buffer.from(proof.signature, 'base64url').toString('base64url') !== proof.signature) throw mailboxError('PROTOCOL');
    credential = await run({ op: 'finish', nonce: proof.nonce, signature: proof.signature }, credentialFrom, handshakeSend);
  } catch (error) {
    close();
    throw error;
  }
  return { run, handshakeSend, requireCurrent, supportsPreKey, close, release };
}

async function queryOwnDeviceRelayPermission({ route, profileId, deviceId, role, senderDeviceId, recipientDeviceId,
  rosterHead, localSignalProof, authority, devices, signal, openTLS = openAutomaticRelayTLS, clock = Date.now,
  publishIdentity = true, terminalLookup = !publishIdentity, content = false }) {
  if (!['sender', 'recipient'].includes(role) || ![senderDeviceId, recipientDeviceId].every(value => hex(value)) ||
      senderDeviceId === recipientDeviceId || deviceId !== (role === 'sender' ? senderDeviceId : recipientDeviceId) ||
      typeof authority?.current !== 'function' || typeof authority?.withCurrent !== 'function' ||
      typeof content !== 'boolean' ||
      typeof publishIdentity !== 'boolean' || typeof terminalLookup !== 'boolean' || (publishIdentity && (localSignalProof?.profileId !== profileId ||
        localSignalProof.deviceId !== deviceId || localSignalProof.rosterHead !== rosterHead))) throw mailboxError('INVALID');
  const { origin, relayId, generationId, tlsFingerprint: fingerprint } = route;
  const scopes = content ? role === 'sender' ? 64 : 128 : role === 'sender' ? 16 : 32;
  const selected = Object.freeze({ profileId, deviceId, rosterHead, relayId, generationId, scopes, fingerprint });
  const { run, handshakeSend, release } = await openOwnDeviceRelaySession({ selected, origin, authority, devices, openTLS,
    signal, clock, terminalLookup });
  try {
    if (publishIdentity) {
      await run({ op: content ? 'publishOwnDeviceContentIdentity' : 'publishOwnDeviceSyncIdentity', scopes, rosterHead,
        signalPublicKey: localSignalProof.signalPublicKey, signature: localSignalProof.signature }, reply => {
        if (!isShape(reply, ['ok']) || reply.ok !== true) throw mailboxError('PROTOCOL');
        return true;
      }, handshakeSend);
    }
    return await run({ op: content ? 'lookupOwnDeviceContent' : 'lookupOwnDeviceSync', scopes,
      senderDeviceId, recipientDeviceId }, reply => {
      if (!isShape(reply, ['rosterHead', 'routeRevision', 'expiresAtMs', 'peerSignalProof',
        ...(content ? ['approvalDigest', 'approvalRevision', 'approvalOperation', 'permissionRevisions'] : [])]) ||
          reply.rosterHead !== rosterHead || !timestamp(reply.routeRevision) || !timestamp(reply.expiresAtMs)) throw mailboxError('PROTOCOL');
      if (content && (!hex(reply.approvalDigest) || !hex(reply.approvalOperation) ||
          !Array.isArray(reply.permissionRevisions) || reply.permissionRevisions.length !== 2 ||
          reply.permissionRevisions.some(value => !Number.isSafeInteger(value) || value <= 2 ** 50) ||
          reply.approvalRevision !== reply.permissionRevisions[0] ||
          reply.routeRevision !== reply.permissionRevisions[senderDeviceId < recipientDeviceId ? 0 : 1])) {
        throw mailboxError('PROTOCOL');
      }
      return Object.freeze(reply);
    }, handshakeSend);
  } finally {
    await release();
  }
}

async function openOwnDeviceRelayMailbox({ capability, devices, openTLS = openAutomaticRelayTLS, signal,
  clock = Date.now, content = false }) {
  const authority = readOwnDeviceSyncAuthority(capability);
  if (!authority || typeof content !== 'boolean' ||
      (authority.contentTransport === true) !== content) throw mailboxError('DENIED');
  const { context, role, deviceId } = capability;
  const { profileId, rosterHead, senderDeviceId, recipientDeviceId, routeRevision, expiresAtMs } = context;
  const temporary = authority.temporaryTransport;
  if (temporary) {
    if (!(signal instanceof AbortSignal) || signal.aborted || await authority.withCurrent(() => true) !== true) throw mailboxError('DENIED');
    signal = AbortSignal.any([signal, temporary.signal]);
    ({ devices, openTLS, clock } = temporary);
  }
  const route = temporary?.route ?? context.route;
  const { origin, relayId, generationId, tlsFingerprint: fingerprint } = route;
  const scopes = content ? role === 'sender' ? 64 : 128 : role === 'sender' ? 16 : 32;
  const selected = Object.freeze({ profileId, deviceId, rosterHead, relayId, generationId, scopes, fingerprint });
  const { run, handshakeSend, requireCurrent, supportsPreKey, close, release } = await openOwnDeviceRelaySession({
    selected, origin, authority, devices, openTLS, signal, clock,
  });

  function exactPacket(input, field) {
    const packet = input?.address;
    const keys = field ? [...packetFields, field] : packetFields;
    if (!isShape(input, keys) || Reflect.ownKeys(input).length !== keys.length ||
        !isShape(packet, addressFields) || Reflect.ownKeys(packet).length !== addressFields.length ||
        packet.senderProfileId !== profileId || packet.recipientProfileId !== profileId || packet.senderDeviceId !== senderDeviceId ||
        packet.recipientDeviceId !== recipientDeviceId || !hex(packet.envelopeId) || input.routeRevision !== routeRevision ||
        !timestamp(input.expiresAtMs) || input.expiresAtMs > expiresAtMs) throw mailboxError('INVALID');
    return packet.envelopeId;
  }

  if (role === 'sender') return Object.freeze({ role, deviceId, context, requireCurrent, supportsPreKey, close, release,
    async claimSignalPreKey(attemptId, { signal, withSend } = {}) {
      if (!supportsPreKey) throw mailboxError('DENIED');
      if (!hex(attemptId)) throw mailboxError('INVALID');
      return run({ op: content ? 'claimOwnDeviceContentPreKey' : 'claimOwnDeviceSyncPreKey',
        senderDeviceId, recipientDeviceId, routeRevision, attemptId }, reply => {
        if (!isShape(reply, ['proof'])) throw mailboxError('PROTOCOL');
        if (reply.proof === null) return null;
        const verified = authority.verifyPreKey(reply.proof);
        if (!verified) throw mailboxError('PROTOCOL');
        return Object.freeze({ ...verified, expiresAtMs: Math.min(expiresAtMs, verified.expiresAtMs) });
      }, withSend, signal);
    },
    async submit(input, { signal, withSend } = {}) {
      const envelopeId = exactPacket(input, 'ciphertext');
      if (!Buffer.isBuffer(input.ciphertext) || !input.ciphertext.length || input.ciphertext.length > maxPacketBytes) throw mailboxError('INVALID');
      return run({ op: content ? 'submitOwnDeviceContent' : 'submitOwnDeviceSync',
        recipientId: profileId, recipientDeviceId, envelopeId, expiresAtMs: input.expiresAtMs,
        ciphertext: input.ciphertext.toString('base64'), routeRevision }, reply => {
        sequenceFrom(reply);
        return { status: 'accepted' };
      }, withSend, signal);
    },
  });

  return Object.freeze({ role, deviceId, context, requireCurrent, supportsPreKey, close, release,
    async publishSignalPreKey(proof, { signal, withSend } = {}) {
      if (!supportsPreKey) throw mailboxError('DENIED');
      const publication = parseFriendsSignalPreKeyProof(proof);
      if (publication?.profileId !== profileId || publication.deviceId !== deviceId ||
          publication.relayId !== relayId || publication.generationId !== generationId ||
          publication.rosterHead !== rosterHead) throw mailboxError('INVALID');
      await run({ op: content ? 'publishOwnDeviceContentPreKey' : 'publishOwnDeviceSyncPreKey',
        proof: publication }, acknowledgementFrom, withSend, signal);
    },
    async pending(cursor = null, { signal } = {}) {
      if (cursor !== null && !hex(cursor)) throw mailboxError('INVALID');
      return run({ op: content ? 'pendingOwnDeviceContent' : 'pendingOwnDeviceSync',
        senderDeviceId, routeRevision, cursor }, reply => {
        const page = pendingFrom(reply, cursor);
        const items = page.items.map(row => {
          if (row.senderId !== profileId || row.senderDeviceId !== senderDeviceId || row.expiresAtMs > expiresAtMs) {
            throw mailboxError('PROTOCOL');
          }
          return Object.freeze({ address: Object.freeze({ senderProfileId: profileId, senderDeviceId,
            recipientProfileId: profileId, recipientDeviceId, envelopeId: row.envelopeId }),
          expiresAtMs: row.expiresAtMs, routeRevision });
        });
        return Object.freeze({ items: Object.freeze(items), nextCursor: page.nextCursor });
      }, handshakeSend, signal, maxPendingPageBytes);
    },
    async fetch(input, { signal, withSend } = {}) {
      const envelopeId = exactPacket(input);
      return run({ op: content ? 'fetchOwnDeviceContent' : 'fetchOwnDeviceSync',
        senderId: profileId, senderDeviceId, envelopeId, routeRevision }, reply => {
        const packet = envelopeFrom(reply);
        if (packet.ciphertext.length > maxPacketBytes || packet.expiresAtMs !== input.expiresAtMs) throw mailboxError('PROTOCOL');
        return packet;
      }, withSend, signal);
    },
    async acknowledge(input, { signal, withSend } = {}) {
      const envelopeId = exactPacket(input, 'digest');
      if (!hex(input.digest)) throw mailboxError('INVALID');
      return run({ op: content ? 'acknowledgeOwnDeviceContent' : 'acknowledgeOwnDeviceSync',
        senderId: profileId, senderDeviceId, envelopeId, routeRevision, digest: input.digest },
        reply => {
          acknowledgementFrom(reply);
          return { status: 'acknowledged' };
        }, withSend, signal);
    },
  });
}

module.exports = { openOwnDeviceRelayMailbox, queryOwnDeviceRelayPermission };
