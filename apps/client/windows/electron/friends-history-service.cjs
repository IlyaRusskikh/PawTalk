'use strict';

const { randomBytes } = require('node:crypto');

const profilePattern = /^[a-f0-9]{64}$/;
const cursorPattern = /^[a-f0-9]{32}$/;
const pageSize = 25;
const maxCursors = 128;

function readRequest(request) {
  if (!request || typeof request !== 'object' || Array.isArray(request) ||
      Object.keys(request).some(key => key !== 'peerId' && key !== 'cursor') ||
      typeof request.peerId !== 'string' || !profilePattern.test(request.peerId)) return null;
  const cursor = request.cursor === undefined ? null : request.cursor;
  if (cursor !== null && (typeof cursor !== 'string' || !cursorPattern.test(cursor))) return null;
  return { peerId: request.peerId, cursor };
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
  if (cursor === null) return { items, cursor };
  if (typeof cursor?.before !== 'string' ||
      !((cursor.phase === 'recent' && /^\d{16}$/.test(cursor.before)) ||
        (cursor.phase === 'legacy' && (cursor.before === '' || profilePattern.test(cursor.before))))) {
    throw new Error('Invalid Friends history cursor');
  }
  return { items, cursor: { phase: cursor.phase, before: cursor.before } };
}

function createFriendsHistoryService({ readIdentity, openStore, mayRead }) {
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

  async function readPage(request, epoch) {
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
      if (request.cursor !== null && (!seek || seek.profileId !== profileId || seek.peerId !== request.peerId)) {
        return { status: 'invalid-request' };
      }

      if (!current) {
        const store = await openStore(profileId);
        if (!allowed(epoch)) {
          await closeStore(store);
          return revokedStatus();
        }
        if (!store) return { status: 'unavailable' };
        current = { profileId, store };
        const confirmed = await readIdentity();
        if (!allowed(epoch) || confirmed?.profileId !== profileId) return revokedStatus();
      }
      const page = await current.store.readIncomingHistory({
        profileId, peerId: request.peerId, cursor: seek?.cursor ?? null, limit: pageSize,
      });
      if (!allowed(epoch)) return revokedStatus();
      const confirmed = await readIdentity();
      if (!allowed(epoch) || confirmed?.profileId !== profileId) return revokedStatus();
      const { items, cursor } = projectPage(page);
      let nextCursor = null;
      if (cursor !== null) {
        nextCursor = randomBytes(16).toString('hex');
        cursors.set(nextCursor, { cursor, profileId, peerId: request.peerId });
        if (cursors.size > maxCursors) cursors.delete(cursors.keys().next().value);
      }
      return { status: 'ready', items, nextCursor };
    } catch (error) {
      if (epoch !== revision || !foreground()) return revokedStatus();
      void revoke();
      return { status: error?.code === 'DM_STORAGE_UNINITIALIZED' ? 'storage-uninitialized' : 'unavailable' };
    }
  }

  return Object.freeze({
    read(input) {
      const request = readRequest(input);
      if (!request) return Promise.resolve({ status: 'invalid-request' });
      if (ended || failed) return Promise.resolve({ status: 'unavailable' });
      if (active) return Promise.resolve({ status: 'busy' });
      const task = readPage(request, revision);
      active = task;
      return task.finally(() => { active = undefined; });
    },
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
  ipcMain.handle('friends-history-read', async (event, ...args) => {
    authorized(event);
    if (args.length !== 1) return { status: 'invalid-request' };
    const mayReply = history.guardReply();
    const result = await history.read(args[0]);
    authorized(event);
    if (result.status === 'ready' && !mayReply()) return { status: 'locked' };
    return result;
  });
}

module.exports = { createFriendsHistoryService, registerFriendsHistoryIPC };
