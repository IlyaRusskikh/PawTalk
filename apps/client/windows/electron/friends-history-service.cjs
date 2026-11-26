'use strict';

const { randomBytes } = require('node:crypto');
const { FriendsPairStore } = require('./friends-pair-store.cjs');

const profilePattern = /^[a-f0-9]{64}$/;
const cursorPattern = /^[a-f0-9]{32}$/;
const pageSize = 25;
// Pair snapshots can be up to 1 MiB each. Keep directory decode work bounded separately.
const directoryScanSize = 12;
const maxCursors = 128;

function readRequest(request, operation) {
  const addressed = operation === 'read';
  if (!request || typeof request !== 'object' || Array.isArray(request) ||
      Object.keys(request).some(key => key !== 'cursor' && (!addressed || key !== 'peerId'))) return null;
  if (addressed && (typeof request.peerId !== 'string' || !profilePattern.test(request.peerId))) return null;
  const cursor = request.cursor === undefined ? null : request.cursor;
  if (cursor !== null && (typeof cursor !== 'string' || !cursorPattern.test(cursor))) return null;
  return { peerId: addressed ? request.peerId : null, cursor };
}

function projectPage(page) {
  if (!Array.isArray(page?.items) || page.items.length > pageSize) throw new Error('Invalid Friends history page');
  const items = page.items.map(item => {
    const { messageId, text, sequence } = item ?? {};
    if (typeof messageId !== 'string' || !profilePattern.test(messageId) ||
        typeof text !== 'string' || !text.length || Buffer.byteLength(text) > 64 * 1024 ||
        (sequence !== null && (!Number.isSafeInteger(sequence) || sequence <= 0))) {
      throw new Error('Invalid Friends history item');
    }
    return { messageId, text, sequence };
  });
  const cursor = page.nextCursor;
  if (cursor === null) return { payload: { items }, cursor };
  if (typeof cursor?.before !== 'string' ||
      !((cursor.phase === 'recent' && /^\d{16}$/.test(cursor.before)) ||
        (cursor.phase === 'legacy' && (cursor.before === '' || profilePattern.test(cursor.before))))) {
    throw new Error('Invalid Friends history cursor');
  }
  return { payload: { items }, cursor: { phase: cursor.phase, before: cursor.before } };
}

function projectConversations(page) {
  if (!Array.isArray(page?.peers) || page.peers.length > pageSize) throw new Error('Invalid Friends conversation page');
  let previous;
  const peers = page.peers.map(peer => {
    if (typeof peer !== 'string' || !profilePattern.test(peer) || (previous && peer >= previous)) {
      throw new Error('Invalid Friends conversation peer');
    }
    previous = peer;
    return peer;
  });
  const cursor = page.nextCursor;
  if (cursor !== null && (typeof cursor !== 'string' || !profilePattern.test(cursor) || (previous && cursor > previous))) {
    throw new Error('Invalid Friends conversation cursor');
  }
  return { payload: { peers }, cursor };
}

function createFriendsHistoryService({ readIdentity, openStore, initializeStore, mayRead, now = Date.now }) {
  const cursors = new Map();
  let revision = 0;
  let current;
  let active;
  let closure = Promise.resolve();
  let ended = false;
  let failed = false;

  function closeStore(store) {
    if (store) {
      closure = closure.then(() => store.close()).catch(() => { failed = true; });
    }
    return closure;
  }

  function revoke() {
    revision++;
    cursors.clear();
    const store = current?.store;
    current = undefined;
    return closeStore(store);
  }

  async function invalidate() {
    const pending = active;
    await revoke();
    await pending;
    await closure;
  }

  function foreground() {
    try { return mayRead() === true; } catch { return false; }
  }

  function allowed(epoch) {
    return !ended && !failed && epoch === revision && foreground();
  }

  function revokedStatus() {
    void revoke();
    return { status: ended || failed ? 'unavailable' : 'locked' };
  }

  async function readPage(request, epoch, operation) {
    try {
      await closure;
      if (!allowed(epoch)) return revokedStatus();
      const profileId = (await readIdentity())?.profileId;
      if (!allowed(epoch)) return revokedStatus();
      if (profileId === undefined) {
        void revoke();
        return { status: 'identity-required' };
      }
      if (typeof profileId !== 'string' || !profilePattern.test(profileId)) throw new Error('Invalid Friends profile');

      if (current && current.profileId !== profileId) {
        cursors.clear();
        const store = current.store;
        current = undefined;
        await closeStore(store);
        if (!allowed(epoch)) return revokedStatus();
      }
      const seek = request.cursor === null ? null : cursors.get(request.cursor);
      if (request.cursor !== null && (!seek || seek.profileId !== profileId || seek.operation !== operation || seek.peerId !== request.peerId)) {
        return { status: 'invalid-request' };
      }

      if (!current) {
        let store;
        try {
          store = await openStore(profileId);
        } catch (error) {
          if (operation !== 'initialize' || error?.code !== 'DM_STORAGE_UNINITIALIZED' ||
              typeof initializeStore !== 'function') throw error;
          if (!allowed(epoch)) return revokedStatus();
          const confirmed = await readIdentity();
          if (!allowed(epoch) || confirmed?.profileId !== profileId) return revokedStatus();
          store = await initializeStore(profileId);
        }
        if (!allowed(epoch)) {
          await closeStore(store);
          return revokedStatus();
        }
        if (!store) return { status: 'unavailable' };
        current = { profileId, store };
        const confirmed = await readIdentity();
        if (!allowed(epoch) || confirmed?.profileId !== profileId) return revokedStatus();
      }
      if (operation === 'initialize') return { status: 'initialized' };
      const directory = operation === 'friends' || operation === 'requests';
      const options = { profileId, cursor: seek?.cursor ?? null, limit: directory ? directoryScanSize : pageSize };
      const readAt = directory ? now() : null;
      const page = directory
        ? await new FriendsPairStore({ storage: current.store, localProfileId: profileId })
          .listDirectory({ ...options, kind: operation, nowMs: readAt })
        : operation === 'list'
          ? await current.store.listIncomingConversations(options)
          : await current.store.readIncomingHistory({ ...options, peerId: request.peerId });
      if (!allowed(epoch)) return revokedStatus();
      const confirmed = await readIdentity();
      if (!allowed(epoch) || confirmed?.profileId !== profileId) return revokedStatus();
      const replyAt = directory ? now() : null;
      if (directory && (!Number.isSafeInteger(replyAt) || replyAt < readAt)) return { status: 'unavailable' };
      const projection = directory
        ? { payload: { rows: operation === 'requests' ? page.rows.filter(row => row.expiresAtMs > replyAt) : page.rows },
          cursor: page.nextCursor }
        : operation === 'list' ? projectConversations(page) : projectPage(page);
      const { payload, cursor } = projection;
      let nextCursor = null;
      if (cursor !== null) {
        nextCursor = randomBytes(16).toString('hex');
        cursors.set(nextCursor, { cursor, profileId, peerId: request.peerId, operation });
        if (cursors.size > maxCursors) cursors.delete(cursors.keys().next().value);
      }
      return { status: 'ready', ...payload, nextCursor };
    } catch (error) {
      if (epoch !== revision || !foreground()) return revokedStatus();
      if (error?.code === 'DM_FRIENDS_DIRECTORY_UNAVAILABLE') return { status: 'unavailable' };
      void revoke();
      return { status: error?.code === 'DM_STORAGE_UNINITIALIZED' ? 'storage-uninitialized' : 'unavailable' };
    }
  }

  function read(input, operation) {
    const request = operation === 'initialize' ? { peerId: null, cursor: null } : readRequest(input, operation);
    if (!request) return Promise.resolve({ status: 'invalid-request' });
    if (ended || failed) return Promise.resolve({ status: 'unavailable' });
    if (active) return Promise.resolve({ status: 'busy' });
    const task = readPage(request, revision, operation);
    active = task;
    return task.finally(() => { active = undefined; });
  }

  return Object.freeze({
    read: input => read(input, 'read'),
    list: input => read(input, 'list'),
    friends: input => read(input, 'friends'),
    requests: input => read(input, 'requests'),
    initialize: () => read(undefined, 'initialize'),
    guardReply() {
      const epoch = revision;
      return () => allowed(epoch);
    },
    invalidate,
    close() {
      ended = true;
      return invalidate();
    },
  });
}

function registerFriendsHistoryIPC({ ipcMain, authorized, history }) {
  for (const [channel, method, arity] of [
    ['friends-history-read', 'read', 1],
    ['friends-conversations-list', 'list', 1],
    ['friends-contacts-list', 'friends', 1],
    ['friends-requests-list', 'requests', 1],
    ['friends-storage-initialize', 'initialize', 0],
  ]) {
    ipcMain.handle(channel, async (event, ...args) => {
      authorized(event);
      if (args.length !== arity) return { status: 'invalid-request' };
      const mayReply = history.guardReply();
      const result = await history[method](...args);
      authorized(event);
      if ((result.status === 'ready' || result.status === 'initialized') && !mayReply()) return { status: 'locked' };
      return result;
    });
  }
}

module.exports = { createFriendsHistoryService, registerFriendsHistoryIPC };
