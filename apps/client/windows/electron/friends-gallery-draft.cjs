'use strict';

const { createHash, randomBytes } = require('node:crypto');
const path = require('node:path');
const { maxFileBytes } = require('./friends-file-crypto.cjs');
const { maxGalleryFiles } = require('./friends-media-publication.cjs');
const { maxFriendsClipboardBytes, readFriendsClipboardFiles } = require('../../../../shared/friends-clipboard.mjs');
const { openFriendsClipboardFile } = require('./dm-outgoing-file-intent.cjs');

const scopeFields = ['window', 'document', 'generation', 'profileId', 'peerId', 'friendSinceMs', 'pairRevision'];
const imageTypes = new Set(['image/png', 'image/jpeg', 'image/webp']);
const videoTypes = new Set(['video/mp4', 'video/webm']);
const id = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const object = value => value !== null && typeof value === 'object';
const unavailable = Object.freeze({ status: 'unavailable' });
const locked = Object.freeze({ status: 'locked' });
const cancelled = Object.freeze({ status: 'cancelled' });
const busy = Object.freeze({ status: 'busy' });
const none = Object.freeze({ status: 'none' });
const newToken = () => randomBytes(16).toString('hex');

function readScope(input) {
  if (!object(input?.window) || !object(input.document) || !Number.isSafeInteger(input.generation) || input.generation < 0 ||
      !id(input.profileId) || !id(input.peerId) || input.profileId === input.peerId ||
      !positive(input.friendSinceMs) || !positive(input.pairRevision) || !(input.signal instanceof AbortSignal) ||
      typeof input.isCurrent !== 'function' || typeof input.isForeground !== 'function') return null;
  return Object.freeze(Object.fromEntries([...scopeFields, 'signal', 'isCurrent', 'isForeground'].map(field => [field, input[field]])));
}

function current(scope, foreground = true) {
  try {
    return !!scope && !scope.signal.aborted && scope.isCurrent() === true && (!foreground || scope.isForeground() === true);
  } catch { return false; }
}

function metadata(selected, allowGeneric) {
  const { originalName: name, plaintextBytes: bytes, kind, mediaType } = selected ?? {};
  if (typeof selected?.close !== 'function' || typeof selected.verify !== 'function' ||
      typeof selected.source?.stat !== 'function' || typeof selected.source?.read !== 'function' ||
      !positive(bytes) || bytes > maxFileBytes ||
      !(kind === 'image' && imageTypes.has(mediaType) || kind === 'video' && videoTypes.has(mediaType) ||
        allowGeneric && kind === 'file' && mediaType === 'application/octet-stream') ||
      typeof name !== 'string' || name.trim().length === 0 || name === '.' || name === '..' ||
      /[\/\\\x00-\x1f\x7f\p{Bidi_Control}]/u.test(name) || Buffer.byteLength(name) > 255 ||
      Buffer.from(name, 'utf8').toString('utf8') !== name) throw new Error('Invalid Paw gallery file');
  return Object.freeze({ attachmentId: randomBytes(32).toString('hex'), name, bytes, mediaType });
}

function sameScope(left, right) { return scopeFields.every(field => left[field] === right[field]); }

async function closeEntries(entries) {
  await Promise.allSettled(entries.map(async ({ selected }) => { await selected?.close?.(); }));
}

// Main retains the approved open file handles. The chooser can temporarily
// blur the app, but both the original ownership and foreground must be live
// before publishing any selection or handing the handles to the local queue.
function createFriendsGalleryDraft({ pickSources, openSelectedFile }) {
  if (typeof pickSources !== 'function' || typeof openSelectedFile !== 'function') throw new TypeError('Trusted gallery picker required');
  let draft;
  let picker;
  let lifetime = {};

  function project(group) {
    const single = group.entries.length === 1 && group.entries[0].pasted;
    return Object.freeze({ status: 'selected', token: group.token,
      attachments: Object.freeze(group.entries.map(entry => entry.metadata)), ...(single && { single: true }) });
  }

  async function retire(group) {
    if (!group || draft !== group) return;
    draft = undefined;
    group.scope.signal.removeEventListener('abort', group.onAbort);
    group.controller.abort();
    await closeEntries(group.entries);
  }

  function clear() {
    lifetime = {};
    picker?.controller.abort();
    return retire(draft);
  }

  function owns(group, scope, token) {
    return !!group && group.token === token && sameScope(group.scope, scope) &&
      current(group.scope, false) && !group.controller.signal.aborted;
  }

  function snapshot(input) {
    const scope = readScope(input);
    if (!current(scope)) return locked;
    if (picker && sameScope(picker.scope, scope)) return busy;
    const group = draft;
    if (!group || !owns(group, scope, group.token)) return none;
    return group.inUse ? busy : project(group);
  }

  async function select(input, token, pasted) {
    const scope = readScope(input);
    if (!current(scope)) return locked;
    if (picker || draft?.inUse) return busy;
    if (draft && !current(draft.scope, false)) await retire(draft);
    if (picker || draft?.inUse) return busy;
    const previous = draft;
    if (previous ? !owns(previous, scope, token) : token !== undefined) return unavailable;
    if (previous?.entries.length === maxGalleryFiles) return unavailable;
    if (previous?.entries.some(entry => entry.selected.kind === 'file')) return unavailable;
    if (!current(scope)) return locked;
    const controller = new AbortController();
    const operation = { controller, scope };
    picker = operation;
    const signal = AbortSignal.any([scope.signal, controller.signal]);
    const live = () => !signal.aborted && current(scope) && draft === previous && (!previous || owns(previous, scope, token));
    const check = () => { if (!live()) throw new Error('Paw gallery scope closed'); };
    const opened = [];
    let keep = false;
    try {
      check();
      const files = pasted === undefined ? await pickSources({ signal }) : readFriendsClipboardFiles(pasted);
      check();
      if (files === null) return pasted === undefined ? cancelled : unavailable;
      if (!Array.isArray(files) || files.length < 1 || files.length + (previous?.entries.length ?? 0) > maxGalleryFiles) return unavailable;
      if (pasted === undefined) {
        if (Array.from(files).some(file => typeof file !== 'string' || file.includes('\0') || !path.isAbsolute(file)) ||
            new Set(files).size !== files.length) return unavailable;
      } else {
        const retained = previous?.entries.reduce((bytes, entry) => bytes + (entry.pasted ? entry.metadata.bytes : 0), 0) ?? 0;
        if (files.reduce((total, file) => total + file.bytes.byteLength, retained) > maxFriendsClipboardBytes) return unavailable;
      }
      const allowGeneric = pasted !== undefined && !previous && files.length === 1;
      const priorClipboardKeys = pasted && new Set(previous?.entries.filter(entry => entry.pasted).map(entry => entry.clipboardKey));
      for (const file of files) {
        check();
        const clipboardKey = priorClipboardKeys && JSON.stringify([file.name, createHash('sha256').update(file.bytes).digest('hex')]);
        if (clipboardKey && priorClipboardKeys.has(clipboardKey)) return unavailable;
        if (clipboardKey) priorClipboardKeys.add(clipboardKey);
        const selected = pasted === undefined ? await openSelectedFile(file, check) : openFriendsClipboardFile(file);
        const entry = { selected, metadata: undefined, pasted: pasted !== undefined, clipboardKey };
        opened.push(entry);
        check();
        entry.metadata = metadata(selected, allowGeneric);
      }
      check();
      if (previous) {
        previous.entries.push(...opened);
        previous.token = newToken();
      } else {
        const group = { scope, token: newToken(), entries: opened, controller: new AbortController(), inUse: false };
        group.onAbort = () => { void retire(group); };
        scope.signal.addEventListener('abort', group.onAbort, { once: true });
        draft = group;
      }
      keep = true;
      return project(draft);
    } catch { return live() ? unavailable : locked; }
    finally {
      if (!keep) await closeEntries(opened);
      if (picker === operation) picker = undefined;
    }
  }

  async function change(input, token, attachmentId, cancelAll) {
    const scope = readScope(input);
    if (!current(scope)) return locked;
    const group = draft;
    if (!owns(group, scope, token)) return unavailable;
    if (picker || group.inUse) return busy;
    if (cancelAll) {
      await retire(group);
      return cancelled;
    }
    const index = group.entries.findIndex(entry => entry.metadata.attachmentId === attachmentId);
    if (index < 0) return unavailable;
    const removed = group.entries.splice(index, 1);
    group.token = newToken();
    const next = group.token;
    if (!group.entries.length) await retire(group);
    await closeEntries(removed);
    if (!current(scope)) return locked;
    if (!group.entries.length) return cancelled;
    return draft === group && owns(group, scope, next) ? project(group) : unavailable;
  }

  async function withSources(input, token, work) {
    const scope = readScope(input);
    if (!current(scope)) return locked;
    const group = draft;
    if (!owns(group, scope, token) || (group.entries.length < 2 && !group.entries[0]?.pasted) || typeof work !== 'function') return unavailable;
    if (picker || group.inUse) return busy;
    const activeLifetime = lifetime;
    group.inUse = true;
    const signal = AbortSignal.any([scope.signal, group.controller.signal]);
    const requireCurrent = () => !signal.aborted && draft === group && owns(group, scope, token) && current(scope);
    try {
      for (const { selected } of group.entries) {
        if (!requireCurrent()) return locked;
        await selected.verify();
      }
      if (!requireCurrent()) return locked;
      const result = await work({ selections: Object.freeze(group.entries.map(entry => entry.selected)), requireCurrent, signal });
      const deliver = requireCurrent();
      if (result?.status === 'queued') await retire(group);
      return deliver && activeLifetime === lifetime && current(scope) ? result : locked;
    } catch { return requireCurrent() ? unavailable : locked; }
    finally { group.inUse = false; }
  }

  return Object.freeze({ snapshot, select: (scope, token) => select(scope, token),
    paste: (scope, token, files) => select(scope, token, files),
    remove: (scope, token, attachmentId) => change(scope, token, attachmentId, false),
    cancel: (scope, token) => change(scope, token, undefined, true), withSources, clear });
}

module.exports = { createFriendsGalleryDraft };
