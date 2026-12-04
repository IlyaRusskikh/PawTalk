import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { maxFriendsClipboardBytes } from '../../../../shared/friends-clipboard.mjs';
import { createFriendsGalleryDraft } from '../electron/friends-gallery-draft.cjs';

const id = character => character.repeat(64);
const photo = path.resolve('private', 'photo.png');
const movie = path.resolve('private', 'movie.mp4');
const second = path.resolve('private', 'second.png');

function fixture() {
  const controller = new AbortController();
  const state = { foreground: true, current: true, picks: [], opened: [], verified: [], closed: [] };
  const scope = { window: {}, document: {}, generation: 1, profileId: id('a'), peerId: id('b'),
    friendSinceMs: 100, pairRevision: 2, signal: controller.signal, isCurrent: () => state.current,
    isForeground: () => state.foreground };
  function source(file) {
    const name = path.basename(file);
    const video = name.endsWith('.mp4');
    return { source: { async stat() {}, async read() {} }, originalName: name, plaintextBytes: video ? 100 : 50,
      kind: video ? 'video' : 'image', mediaType: video ? 'video/mp4' : 'image/png',
      async verify() { state.verified.push(name); }, async close() { state.closed.push(name); } };
  }
  state.open = async file => source(file);
  state.pick = async () => [photo, movie];
  const drafts = createFriendsGalleryDraft({
    async pickSources(input) { state.picks.push(input); return state.pick(input); },
    async openSelectedFile(file, check) {
      check();
      const selected = await state.open(file, check);
      state.opened.push(selected);
      return selected;
    },
  });
  return { drafts, scope, state, controller, source };
}

test('native gallery retains only projected metadata and exact tokens for add, remove and cancel', async t => {
  const { drafts, scope, state } = fixture();
  t.after(() => drafts.clear());
  const chosen = await drafts.select(scope);
  assert.equal(chosen.status, 'selected');
  assert.match(chosen.token, /^[a-f0-9]{32}$/);
  assert.equal(Object.isFrozen(chosen.attachments), true);
  assert.deepEqual(drafts.snapshot(scope), chosen);
  assert.deepEqual(chosen.attachments.map(({ attachmentId, ...entry }) => {
    assert.match(attachmentId, /^[a-f0-9]{64}$/);
    return entry;
  }), [{ name: 'photo.png', bytes: 50, mediaType: 'image/png' }, { name: 'movie.mp4', bytes: 100, mediaType: 'video/mp4' }]);
  assert.equal(JSON.stringify(chosen).includes('private'), false);

  for (const different of [{ window: {} }, { document: {} }, { generation: 2 }, { profileId: id('c') }, { peerId: id('c') },
    { friendSinceMs: 101 }, { pairRevision: 3 }]) {
    const otherScope = { ...scope, ...different };
    assert.deepEqual(drafts.snapshot(otherScope), { status: 'none' });
    assert.deepEqual(await drafts.select(otherScope, chosen.token), { status: 'unavailable' });
    assert.deepEqual(await drafts.cancel(otherScope, chosen.token), { status: 'unavailable' });
    assert.deepEqual(await drafts.withSources(otherScope, chosen.token, () => assert.fail('foreign scope obtained handles')),
      { status: 'unavailable' });
  }
  assert.equal(state.picks.length, 1);
  assert.deepEqual(state.closed, []);
  state.pick = async () => null;
  assert.deepEqual(await drafts.select(scope, chosen.token), { status: 'cancelled' });
  state.pick = async () => [second];
  const added = await drafts.select(scope, chosen.token);
  assert.notEqual(added.token, chosen.token);
  assert.deepEqual(added.attachments.slice(0, 2), chosen.attachments);
  assert.equal(added.attachments[2].name, 'second.png');
  assert.deepEqual(await drafts.cancel(scope, chosen.token), { status: 'unavailable' });

  const removed = await drafts.remove(scope, added.token, chosen.attachments[0].attachmentId);
  assert.notEqual(removed.token, added.token);
  assert.deepEqual(removed.attachments, added.attachments.slice(1));
  assert.deepEqual(state.closed, ['photo.png']);
  assert.deepEqual(await drafts.cancel(scope, removed.token), { status: 'cancelled' });
  assert.deepEqual(drafts.snapshot(scope), { status: 'none' });
  assert.deepEqual(state.closed, ['photo.png', 'movie.mp4', 'second.png']);
});

test('one pasted file stays a scoped draft until explicit send and clears its owned bytes', async t => {
  const { drafts, scope, state } = fixture();
  t.after(() => drafts.clear());
  const bytes = Uint8Array.of(7, 8, 9);
  const selected = await drafts.paste(scope, undefined, [{ name: 'clipboard.txt', bytes }]);
  assert.equal(selected.single, true);
  assert.deepEqual(selected.attachments.map(({ attachmentId, ...metadata }) => metadata),
    [{ name: 'clipboard.txt', bytes: 3, mediaType: 'application/octet-stream' }]);
  assert.equal(state.picks.length, 0);
  bytes.fill(0);
  assert.deepEqual(await drafts.withSources({ ...scope, document: {} }, selected.token, () => assert.fail('foreign document')),
    { status: 'unavailable' });
  let retained;
  assert.deepEqual(await drafts.withSources(scope, selected.token, async ({ selections: [file] }) => {
    retained = file;
    const snapshot = Buffer.alloc(3);
    assert.deepEqual(await file.source.read(snapshot, 0, 3, 0), { bytesRead: 3 });
    assert.deepEqual(snapshot, Buffer.of(7, 8, 9));
    return { status: 'queued' };
  }), { status: 'queued' });
  assert.throws(() => retained.source.stat());
  assert.deepEqual(drafts.snapshot(scope), { status: 'none' });
});

test('pasting refuses file paths, duplicate entries and over-budget additions without changing the existing draft', async t => {
  const { drafts, scope } = fixture();
  t.after(() => drafts.clear());
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIW2NkYGBgAAAABQABh6FO1AAAAABJRU5ErkJggg==', 'base64');
  const visual = { name: 'one.png', bytes: Uint8Array.from(png) };
  const initial = await drafts.paste(scope, undefined, [visual]);
  assert.equal(initial.single, true);
  for (const files of [[visual], [{ ...visual, path: 'C:/private.png' }], [{ ...visual, name: '../private.png' }],
    [{ ...visual, name: 'two.png', bytes: new Uint8Array(maxFriendsClipboardBytes) }],
    [{ name: 'mixed.txt', bytes: new Uint8Array(20) }]]) {
    assert.deepEqual(await drafts.paste(scope, initial.token, files), { status: 'unavailable' });
    assert.deepEqual(drafts.snapshot(scope), initial);
  }
  const added = await drafts.paste(scope, initial.token, [{ ...visual, name: 'two.png' }]);
  assert.equal(added.single, undefined);
  assert.equal(added.attachments.length, 2);
  assert.notEqual(added.token, initial.token);
});

test('sandboxed preload only forwards freshly projected bounded clipboard input', async () => {
  let api;
  const calls = [];
  const source = await readFile(new URL('../electron/preload.cjs', import.meta.url), 'utf8');
  vm.runInNewContext(source, { Uint8Array, ArrayBuffer, TextEncoder, process: { argv: [] }, require(name) {
    assert.equal(name, 'electron');
    return { contextBridge: { exposeInMainWorld(_name, desktop) { api = desktop; } },
      ipcRenderer: { invoke(...args) { calls.push(args); return { status: 'selected' }; } } };
  } });
  const request = { peerId: id('a'), token: 'b'.repeat(32), files: [{ name: 'doc.txt', bytes: Uint8Array.of(1) }] };
  for (const extra of [{ ...request, path: 'C:/private' }, { ...request, token: 'b'.repeat(31) + '\n' },
    { ...request, hidden: new Uint8Array(maxFriendsClipboardBytes + 1) },
    { ...request, files: [{ ...request.files[0], attachment: new Uint8Array(maxFriendsClipboardBytes + 1) }] },
    { ...request, files: [{ ...request.files[0], name: 'C:/private' }] },
    { ...request, files: [{ ...request.files[0], name: 'control\u202e.txt' }] },
    { ...request, files: [Object.defineProperty({ ...request.files[0] }, 'path', { value: 'C:/private' })] }]) {
    assert.equal((await api.pasteFriendsGallery(extra)).status, 'unavailable');
  }
  assert.equal(calls.length, 0);
  assert.equal((await api.pasteFriendsGallery(request)).status, 'selected');
  assert.equal(calls[0][0], 'friends-gallery-paste');
  assert.notEqual(calls[0][1], request);
  assert.notEqual(calls[0][1].files[0], request.files[0]);
  assert.deepEqual(structuredClone(calls[0][1]), request);
});

test('a native chooser may blur temporarily, but changed focus or context blocks the result', async t => {
  const { drafts, scope, state } = fixture();
  t.after(() => drafts.clear());
  let picker = Promise.withResolvers();
  state.pick = () => picker.promise;
  const selecting = drafts.select(scope);
  state.foreground = false;
  assert.deepEqual(await drafts.select(scope), { status: 'locked' });
  state.foreground = true;
  assert.deepEqual(await drafts.select(scope), { status: 'busy' });
  assert.deepEqual(drafts.snapshot(scope), { status: 'busy' });
  assert.deepEqual(drafts.snapshot({ ...scope, generation: 2 }), { status: 'none' });
  picker.resolve([photo]);
  assert.equal((await selecting).status, 'selected');
  await drafts.clear();

  picker = Promise.withResolvers();
  const noFocus = drafts.select(scope);
  state.foreground = false;
  picker.resolve([movie]);
  assert.deepEqual(await noFocus, { status: 'locked' });
  assert.equal(state.opened.length, 1);
  state.foreground = true;

  picker = Promise.withResolvers();
  const oldContext = drafts.select(scope);
  const signal = state.picks.at(-1).signal;
  await drafts.clear();
  assert.equal(signal.aborted, true);
  picker.resolve([movie]);
  assert.deepEqual(await oldContext, { status: 'locked' });
  assert.equal(state.opened.length, 1);
});

test('invalid multi-selection closes prepared handles and cannot replace a live draft', async t => {
  const { drafts, scope, state, source } = fixture();
  t.after(() => drafts.clear());
  const chosen = await drafts.select(scope);
  state.pick = async () => Array.from({ length: 10 }, (_, index) => path.resolve('private', `extra-${index}.png`));
  assert.deepEqual(await drafts.select(scope, chosen.token), { status: 'unavailable' });
  state.pick = async () => ['../relative.png'];
  assert.deepEqual(await drafts.select(scope, chosen.token), { status: 'unavailable' });
  state.pick = async () => [second, second];
  assert.deepEqual(await drafts.select(scope, chosen.token), { status: 'unavailable' });
  assert.equal(state.opened.length, 2);

  const invalid = path.resolve('private', 'misleading\u202ename.png');
  state.pick = async () => [second, invalid];
  state.open = async file => source(file);
  assert.deepEqual(await drafts.select(scope, chosen.token), { status: 'unavailable' });
  assert.deepEqual(state.closed, ['second.png', 'misleading\u202ename.png']);
  assert.deepEqual(await drafts.cancel(scope, chosen.token), { status: 'cancelled' });
  assert.deepEqual(state.closed.slice(2), ['photo.png', 'movie.mp4']);
});

test('queue handoff verifies the exact ordered handles, retains them on failure and consumes them after commit', async t => {
  const { drafts, scope, state } = fixture();
  t.after(() => drafts.clear());
  const chosen = await drafts.select(scope);
  assert.deepEqual(await drafts.withSources(scope, chosen.token, ({ selections, requireCurrent, signal }) => {
    assert.equal(requireCurrent(), true);
    assert.equal(signal.aborted, false);
    assert.equal(Object.isFrozen(selections), true);
    assert.deepEqual(selections, state.opened);
    return { status: 'unavailable' };
  }), { status: 'unavailable' });
  assert.deepEqual(state.verified, ['photo.png', 'movie.mp4']);
  assert.deepEqual(state.closed, []);
  assert.deepEqual(await drafts.withSources(scope, chosen.token, () => ({ status: 'queued', messageId: id('c') })),
    { status: 'queued', messageId: id('c') });
  assert.deepEqual(state.closed, ['photo.png', 'movie.mp4']);
  assert.deepEqual(await drafts.withSources(scope, chosen.token, () => assert.fail('gallery was submitted twice')),
    { status: 'unavailable' });
});

test('invalidating during a file open or trusted queue closes the handles and hides late results', async () => {
  const { drafts, scope, state, controller, source } = fixture();
  const opening = Promise.withResolvers();
  const result = Promise.withResolvers();
  state.open = async file => {
    if (file === photo) return source(file);
    opening.resolve();
    return result.promise;
  };
  const selecting = drafts.select(scope);
  await opening.promise;
  await drafts.clear();
  result.resolve(source(movie));
  assert.deepEqual(await selecting, { status: 'locked' });
  assert.deepEqual(state.closed, ['photo.png', 'movie.mp4']);

  state.open = async file => source(file);
  const chosen = await drafts.select(scope);
  const queued = Promise.withResolvers();
  const entered = Promise.withResolvers();
  const sending = drafts.withSources(scope, chosen.token, async ({ requireCurrent, signal }) => {
    entered.resolve({ requireCurrent, signal });
    await queued.promise;
    return { status: 'queued', messageId: id('c') };
  });
  const work = await entered.promise;
  assert.deepEqual(await drafts.cancel(scope, chosen.token), { status: 'busy' });
  assert.deepEqual(drafts.snapshot(scope), { status: 'busy' });
  controller.abort();
  assert.equal(work.signal.aborted, true);
  assert.equal(work.requireCurrent(), false);
  queued.resolve();
  assert.deepEqual(await sending, { status: 'locked' });
  assert.deepEqual(state.closed, ['photo.png', 'movie.mp4', 'photo.png', 'movie.mp4']);
});
