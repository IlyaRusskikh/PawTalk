import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { setImmediate as nextTurn } from 'node:timers/promises';
import test from 'node:test';
import { jpeg } from './fixtures/dm-attachment-preview.mjs';
import acceptedConsent from '../electron/friends-accepted-consent.cjs';
import consentRevocations from '../electron/friends-consent-revocations.cjs';
import firstContactIntents from '../electron/friends-first-contact-intent.cjs';
import firstContactReturn from '../electron/friends-first-contact-return.cjs';
import history from '../electron/friends-history-service.cjs';
import lifecycleJournal from '../electron/friends-lifecycle-journal.cjs';
import gallery from '../electron/friends-gallery-draft.cjs';
import fileEnvelope from '../electron/dm-file-envelope.cjs';
import archiveAttachment from '../electron/friends-history-attachment-transfer.cjs';
import diagnostics from '../electron/friends-relay-diagnostics.cjs';
import relayPolicy from '../electron/friends-relay-policy.cjs';
import selections from '../electron/friends-relay-selections.cjs';
import pairs from '../electron/friends-pair-store.cjs';
import publicIdentity from '../electron/friends-root-public.cjs';
import outgoing from '../electron/dm-outgoing-text.cjs';

const { createFriendsHistoryService } = history;
const { FriendsPairStore } = pairs;
const { stageAcceptedConsentFromTransaction } = acceptedConsent;
const { readFirstContactReturnFromTransaction, saveFirstContactReturnFromTransaction } = firstContactReturn;
const { friendsProfileIdForRoot } = publicIdentity;
const id = character => character.repeat(64);
const profileId = id('a');
const otherProfileId = id('b');
const peerId = id('c');
const otherPeerId = id('d');
const messageId = id('e');
const item = { messageId, text: 'Private fixture message', sequence: 2 };
const storageCursor = { phase: 'recent', before: '0000000000000002' };
const storageError = code => Object.assign(new Error('synthetic storage error'), { code });

function fixture(t, overrides = {}) {
  let identity = { profileId };
  let allowed = true;
  const store = {
    readIncomingHistory: t.mock.fn(async () => ({ items: [item], nextCursor: null })),
    listIncomingConversations: t.mock.fn(async () => ({ peers: [peerId], nextCursor: null })),
    close: t.mock.fn(async () => {}),
  };
  const openStore = t.mock.fn(overrides.openStore ?? (async () => store));
  const initializeStore = t.mock.fn(overrides.initializeStore ?? (async () => store));
  const mayRead = t.mock.fn(overrides.mayRead ?? (() => allowed));
  const service = createFriendsHistoryService({
    openStore,
    initializeStore,
    mayRead,
    readIdentity: overrides.readIdentity ?? (async () => identity),
    onBadgeChanged: overrides.onBadgeChanged,
  });
  return {
    service,
    store,
    openStore,
    initializeStore,
    mayRead,
    deny() { allowed = false; },
    changeProfile() { identity = { profileId: otherProfileId }; },
  };
}

function searchFixture(t, messages, peerPages) {
  const setup = fixture(t);
  const readHistory = t.mock.fn(async ({ peerId, cursor, limit }) => {
    const remaining = (messages.get(peerId) ?? []).filter(row => {
      if (cursor === null) return true;
      if (cursor.phase === 'recent') return row.sequence === null || row.sequence < Number(cursor.before);
      return row.sequence === null && (cursor.before === '' || row.messageId < cursor.before);
    });
    const items = remaining.slice(0, limit);
    const last = items.at(-1);
    const nextCursor = remaining.length <= limit ? null
      : last.sequence === null ? { phase: 'legacy', before: last.messageId }
        : { phase: 'recent', before: String(last.sequence).padStart(16, '0') };
    return { items, nextCursor };
  });
  const listPeers = t.mock.fn(async ({ cursor, limit }) => {
    assert.equal(limit, 1);
    if (peerPages) return peerPages.get(cursor);
    const peers = [...messages.keys()].sort().reverse().filter(peer => cursor === null || peer < cursor);
    return { peers: peers.slice(0, 1), nextCursor: peers.length > 1 ? peers[0] : null };
  });
  setup.store.transaction = t.mock.fn(async callback => callback({
    readIncomingHistory: readHistory,
    listIncomingConversations: listPeers,
  }));
  t.after(() => setup.service.close());
  return { ...setup, readHistory, listPeers };
}

test('local search matches normalized Russian and English literals in indexed and legacy history', async t => {
  const longText = 'İ'.repeat(210) + '🐾'.repeat(30) + ' ПРИВЕТ A.B ' + '🐾'.repeat(230);
  const messages = new Map([
    [peerId, [
      { ...item, text: longText, sequence: 4 },
      { messageId: id('a'), text: 'CAFE\u0301 AxB', sequence: null },
    ]],
    [otherPeerId, [{ ...item, text: 'привет from another peer', sequence: 9 }]],
  ]);
  const setup = searchFixture(t, messages);
  const search = query => setup.service.search({ peerId, cursor: null, query });
  const russian = await search('  ПрИвЕт ');
  assert.equal(russian.status, 'ready');
  assert.equal(russian.items.length, 1);
  const [match] = russian.items;
  assert.deepEqual(match, { peerId, messageId: item.messageId, sequence: 4, text: match.text });
  assert.match(match.text, /^….*ПРИВЕТ.*…$/u);
  assert.ok(Array.from(match.text).length <= 202);
  assert.doesNotMatch(match.text, /\p{Cs}/u);
  assert.equal((await search('a.b')).items.length, 1, 'punctuation must match literally');
  assert.deepEqual((await search('café')).items,
    [{ peerId, messageId: id('a'), text: 'CAFÉ AxB', sequence: null }]);
  assert.equal(setup.listPeers.mock.callCount(), 0);
  assert.equal(setup.store.readIncomingHistory.mock.callCount(), 0, 'search reads through the authorized transaction');
});

test('local search bounds page work, continues after a no-match batch, and never skips capped results', async t => {
  const rows = Array.from({ length: 107 }, (_, index) => ({
    messageId: index.toString(16).padStart(64, '0'),
    sequence: 107 - index, text: index < 80 ? 'no match' : 'NEEDLE ' + index,
  }));
  const setup = searchFixture(t, new Map([[peerId, rows]]));
  const request = { peerId, query: 'needle', cursor: null };
  const first = await setup.service.search(request);
  assert.deepEqual(first, { status: 'ready', items: [], nextCursor: first.nextCursor });
  assert.match(first.nextCursor, /^[a-f0-9]{32}$/);
  assert.equal(setup.readHistory.mock.callCount(), 4);
  const second = await setup.service.search({ ...request, query: ' NEEDLE ', cursor: first.nextCursor });
  assert.equal(second.items.length, 20);
  assert.match(second.nextCursor, /^[a-f0-9]{32}$/);
  const last = await setup.service.search({ ...request, cursor: second.nextCursor });
  assert.equal(last.nextCursor, null);
  assert.deepEqual([...second.items, ...last.items].map(row => row.messageId), rows.slice(80).map(row => row.messageId));
  assert.equal(setup.store.transaction.mock.callCount(), 3);
});

test('global local search advances bounded empty peer pages, then searches all matching archive peers', async t => {
  const rawCursors = [id('f'), 'f'.repeat(63) + '0', id('e'), 'e'.repeat(63) + '0'];
  const peerPages = new Map([
    ...rawCursors.map((cursor, index) => [rawCursors[index - 1] ?? null, { peers: [], nextCursor: cursor }]),
    [rawCursors.at(-1), { peers: [otherPeerId], nextCursor: otherPeerId }],
    [otherPeerId, { peers: [peerId], nextCursor: null }],
  ]);
  const setup = searchFixture(t, new Map([
    [otherPeerId, [{ ...item, text: 'GLOBAL former friend', sequence: 1 }]],
    [peerId, [{ messageId: id('a'), text: 'global legacy', sequence: null }]],
  ]), peerPages);
  const request = { peerId: null, query: 'global', cursor: null };
  const empty = await setup.service.search(request);
  assert.deepEqual(empty, { status: 'ready', items: [], nextCursor: empty.nextCursor });
  assert.match(empty.nextCursor, /^[a-f0-9]{32}$/);
  assert.equal(setup.listPeers.mock.callCount(), 4);
  assert.equal(setup.readHistory.mock.callCount(), 0);
  const results = await setup.service.search({ ...request, cursor: empty.nextCursor });
  assert.deepEqual(results, {
    status: 'ready', items: [
      { peerId: otherPeerId, messageId: item.messageId, text: 'GLOBAL former friend', sequence: 1 },
      { peerId, messageId: id('a'), text: 'global legacy', sequence: null },
    ], nextCursor: null,
  });
});

test('search continuation is opaque and bound to the normalized query, exact route scope, profile and epoch', async t => {
  const setup = searchFixture(t, new Map([[peerId, Array.from({ length: 26 }, (_, index) => ({
    ...item, sequence: 26 - index,
  }))]]));
  const request = { peerId, query: 'message', cursor: null };
  const first = await setup.service.search(request);
  const continued = { ...request, cursor: first.nextCursor };
  assert.match(first.nextCursor, /^[a-f0-9]{32}$/);
  assert.deepEqual(await setup.service.search({ ...continued, query: 'different' }), { status: 'invalid-request' });
  assert.deepEqual(await setup.service.search({ ...continued, peerId: null }), { status: 'invalid-request' });
  assert.deepEqual(await setup.service.search({ ...continued, peerId: otherPeerId }), { status: 'invalid-request' });
  assert.deepEqual(await setup.service.read({ peerId, cursor: first.nextCursor }), { status: 'invalid-request' });
  await setup.service.invalidate();
  assert.deepEqual(await setup.service.search(continued), { status: 'invalid-request' });
  const reopened = await setup.service.search(request);
  setup.changeProfile();
  assert.deepEqual(await setup.service.search({ ...request, cursor: reopened.nextCursor }), { status: 'invalid-request' });
});

const searchFilters = (overrides = {}) => ({ fromMs: null, toMs: null, linksOnly: false, ...overrides });

test('date-only search uses an inclusive lower and exclusive upper receive time and excludes undated rows', async t => {
  const rows = [
    { ...item, messageId: id('1'), sequence: 5, text: 'before range', receivedAtMs: 9 },
    { ...item, messageId: id('2'), sequence: 4, text: 'on lower boundary', receivedAtMs: 10 },
    { ...item, messageId: id('3'), sequence: 3, text: 'inside range', receivedAtMs: 19 },
    { ...item, messageId: id('4'), sequence: 2, text: 'on upper boundary', receivedAtMs: 20 },
    { ...item, messageId: id('5'), sequence: null, text: 'undated' },
  ];
  const other = { ...item, messageId: id('6'), text: 'other sender', receivedAtMs: 13 };
  const setup = searchFixture(t, new Map([[peerId, rows], [otherPeerId, [other]]]));
  const dateOnly = { peerId: null, query: '   ', cursor: null, filters: searchFilters({ fromMs: 10, toMs: 20 }) };
  const global = await setup.service.search(dateOnly);
  assert.deepEqual(global.items, [{ peerId: otherPeerId, ...other }, { peerId, ...rows[1] }, { peerId, ...rows[2] }]);
  assert.ok(setup.readHistory.mock.calls.every(call => call.arguments[0].includeReceivedAt === true));
  assert.deepEqual((await setup.service.search({ ...dateOnly, peerId })).items,
    [{ peerId, ...rows[1] }, { peerId, ...rows[2] }]);
  assert.deepEqual((await setup.service.search({ peerId, query: '', cursor: null })).items,
    rows.map(row => ({ peerId, ...row })));

  setup.store.readIncomingHistory.mock.mockImplementationOnce(async () => ({ items: [rows[1]], nextCursor: null }));
  assert.equal(Object.hasOwn((await setup.service.read({ peerId })).items[0], 'receivedAtMs'), false);
});

test('link-only search finds literal HTTP(S), leaves other address text out, and clips at the visible link', async t => {
  const longText = '🐾'.repeat(220) + ' e\u0301 (HTTPS://example.com/Doc). ' + '🐾'.repeat(260);
  const rows = [
    { ...item, messageId: id('1'), sequence: 8, text: longText },
    { ...item, messageId: id('2'), sequence: 7, text: 'local http://[::1]:8080/ needle' },
    { ...item, messageId: id('3'), sequence: 6, text: 'example.com, www.example.com and ftp://example.com needle' },
    { ...item, messageId: id('4'), sequence: 5, text: 'missing hosts https:// and http://?q=needle' },
    { ...item, messageId: id('5'), sequence: 4, text: 'malformed https:///example.com needle' },
    { ...item, messageId: id('6'), sequence: 3, text: 'nothttps://example.com needle' },
    { ...item, messageId: id('7'), sequence: null, text: 'legacy https://example.com/ needle' },
  ];
  const setup = searchFixture(t, new Map([[peerId, rows]]));
  const request = { peerId: null, query: '', cursor: null, filters: searchFilters({ linksOnly: true }) };
  const found = await setup.service.search(request);
  assert.deepEqual(found.items.map(row => row.messageId), [id('1'), id('2'), id('7')]);
  assert.match(found.items[0].text, /^….*e\u0301 \(HTTPS:\/\/example\.com\/Doc\)\..*…$/u);
  assert.ok(Array.from(found.items[0].text).length <= 202);
  assert.deepEqual((await setup.service.search({ ...request, query: 'NEEDLE' })).items.map(row => row.messageId),
    [id('2'), id('7')]);
});

test('date or link filter changes cannot reuse a search continuation', async t => {
  const rows = Array.from({ length: 21 }, (_, index) => ({
    ...item, text: 'https://example.com/', sequence: 21 - index, receivedAtMs: 100 + index,
  }));
  const setup = searchFixture(t, new Map([[peerId, rows]]));
  const request = { peerId, query: '', cursor: null, filters: searchFilters({ fromMs: 80, toMs: 130 }) };
  const first = await setup.service.search(request);
  assert.match(first.nextCursor, /^[a-f0-9]{32}$/);
  for (const change of [{ fromMs: 81 }, { toMs: 129 }, { linksOnly: true }]) {
    assert.deepEqual(await setup.service.search({
      ...request, cursor: first.nextCursor, filters: { ...request.filters, ...change },
    }), { status: 'invalid-request' });
  }
  assert.equal((await setup.service.search({ ...request, cursor: first.nextCursor })).items.length, 1);
  const oldShape = { peerId, query: 'example', cursor: null };
  const unfiltered = await setup.service.search(oldShape);
  assert.equal((await setup.service.search({
    ...oldShape, cursor: unfiltered.nextCursor, filters: searchFilters(),
  })).items.length, 1);
});

test('empty global search needs an active filter and malformed filter structures never open a store', async t => {
  const setup = searchFixture(t, new Map());
  const input = { peerId: null, query: 'term', cursor: null };
  for (const filters of [null, undefined, {}, searchFilters({ extra: 1 }), searchFilters({ linksOnly: 1 }),
    searchFilters({ fromMs: -1 }), searchFilters({ fromMs: 0 }), searchFilters({ fromMs: 1.01 }),
    searchFilters({ toMs: 8_640_000_000_000_001 }), searchFilters({ fromMs: 10, toMs: 10 }),
    searchFilters({ fromMs: 10, toMs: 9 })]) {
    assert.deepEqual(await setup.service.search({ ...input, filters }), { status: 'invalid-request' });
  }
  assert.deepEqual(await setup.service.search({ ...input, query: '' }), { status: 'invalid-request' });
  assert.deepEqual(await setup.service.search({ ...input, query: ' ', filters: searchFilters() }),
    { status: 'invalid-request' });
  assert.equal(setup.openStore.mock.callCount(), 0);
  assert.deepEqual(await setup.service.search({
    ...input, query: '', filters: searchFilters({ fromMs: 8_640_000_000_000_000 }),
  }), { status: 'ready', items: [], nextCursor: null });
});

test('rotating bounded search cursors leaves an existing timeline cursor usable', async t => {
  const setup = searchFixture(t, new Map([[peerId, Array.from({ length: 21 }, (_, index) => ({
    ...item, sequence: 21 - index,
  }))]]));
  setup.store.readIncomingHistory.mock.mockImplementationOnce(async () => ({ items: [item], nextCursor: storageCursor }));
  const timeline = await setup.service.read({ peerId });
  assert.match(timeline.nextCursor, /^[a-f0-9]{32}$/);
  const initial = { peerId, query: 'message', cursor: null };
  const first = await setup.service.search(initial);
  for (let index = 0; index < 128; index++) {
    assert.match((await setup.service.search(initial)).nextCursor, /^[a-f0-9]{32}$/);
  }
  assert.deepEqual(await setup.service.search({ ...initial, cursor: first.nextCursor }), { status: 'invalid-request' });
  assert.equal((await setup.service.read({ peerId, cursor: timeline.nextCursor })).status, 'ready');
});

test('invalid search inputs do not open protected storage', async t => {
  const setup = searchFixture(t, new Map());
  const input = { peerId: null, query: 'query', cursor: null };
  for (const query of [null, '', '   ', '\ttext', 'text\n', '\ud800', '\u202e', 'x'.repeat(161)]) {
    assert.deepEqual(await setup.service.search({ ...input, query }), { status: 'invalid-request' });
  }
  assert.deepEqual(await setup.service.search({ ...input, peerId: 'wrong' }), { status: 'invalid-request' });
  assert.deepEqual(await setup.service.search({ ...input, cursor: undefined }), { status: 'invalid-request' });
  assert.deepEqual(await setup.service.search({ ...input, profileId }), { status: 'invalid-request' });
  assert.equal(setup.openStore.mock.callCount(), 0);
});

test('a revoked search returns no loaded snippet', { timeout: 3000 }, async t => {
  const setup = searchFixture(t, new Map());
  const entered = Promise.withResolvers();
  const released = Promise.withResolvers();
  setup.readHistory.mock.mockImplementationOnce(async () => {
    entered.resolve();
    await released.promise;
    return { items: [item], nextCursor: null };
  });
  const pending = setup.service.search({ peerId, query: 'message', cursor: null });
  await entered.promise;
  const navigation = setup.service.read({ peerId });
  setup.deny();
  const invalidated = setup.service.invalidate();
  released.resolve();
  assert.deepEqual(await pending, { status: 'locked' });
  assert.deepEqual(await navigation, { status: 'locked' });
  await invalidated;
});

test('timeline navigation waits for one bounded search without delaying a second search request',
  { timeout: 3000 }, async t => {
    const setup = searchFixture(t, new Map());
    const entered = Promise.withResolvers();
    const released = Promise.withResolvers();
    setup.readHistory.mock.mockImplementationOnce(async () => {
      entered.resolve();
      await released.promise;
      return { items: [item], nextCursor: null };
    });
    const request = { peerId, query: 'message', cursor: null };
    const pending = setup.service.search(request);
    await entered.promise;
    const navigation = setup.service.read({ peerId });
    try {
      assert.deepEqual(await setup.service.search(request), { status: 'busy' });
      assert.equal(setup.store.readIncomingHistory.mock.callCount(), 0);
    } finally {
      released.resolve();
    }
    assert.equal((await pending).status, 'ready');
    assert.equal((await navigation).status, 'ready');
  });

test('permission revoked while opening closes the handle without reading history', { timeout: 3000 }, async t => {
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const setup = fixture(t, {
    async openStore() {
      entered.resolve();
      await release.promise;
      return setup.store;
    },
  });
  t.after(() => setup.service.close());

  const pending = setup.service.read({ peerId, cursor: null });
  await entered.promise;
  setup.deny();
  release.resolve();

  assert.deepEqual(await pending, { status: 'locked' });
  assert.equal(setup.store.readIncomingHistory.mock.callCount(), 0);
  assert.equal(setup.store.close.mock.callCount(), 1);
});

test('identity and storage absence produce status only', async t => {
  const noIdentity = fixture(t, { readIdentity: async () => null });
  t.after(() => noIdentity.service.close());
  assert.deepEqual(await noIdentity.service.read({ peerId, cursor: null }), { status: 'identity-required' });
  assert.equal(noIdentity.openStore.mock.callCount(), 0);

  const noStore = fixture(t, { openStore: async () => null });
  t.after(() => noStore.service.close());
  assert.deepEqual(await noStore.service.read({ peerId, cursor: null }), { status: 'unavailable' });
  assert.equal(noStore.openStore.mock.callCount(), 1);

  const uninitialized = fixture(t, {
    async openStore() {
      throw Object.assign(new Error('synthetic storage path'), { code: 'DM_STORAGE_UNINITIALIZED' });
    },
  });
  t.after(() => uninitialized.service.close());
  assert.deepEqual(await uninitialized.service.read({ peerId }), { status: 'storage-uninitialized' });
  assert.equal(uninitialized.initializeStore.mock.callCount(), 0);
});

test('explicit initialization opens first and reuses both the active and persisted store', async t => {
  let persisted = false;
  const onBadgeChanged = t.mock.fn(async () => { throw new Error('synthetic badge sink unavailable'); });
  const { service, store, openStore, initializeStore } = fixture(t, {
    onBadgeChanged,
    async openStore() {
      if (!persisted) throw storageError('DM_STORAGE_UNINITIALIZED');
      return store;
    },
    async initializeStore() {
      persisted = true;
      return store;
    },
  });
  t.after(() => service.close());

  assert.deepEqual(await service.initialize(), { status: 'initialized' });
  assert.deepEqual(openStore.mock.calls.map(call => call.arguments), [[profileId]]);
  assert.deepEqual(initializeStore.mock.calls.map(call => call.arguments), [[profileId]]);
  assert.deepEqual(await service.initialize(), { status: 'initialized' });
  assert.deepEqual(await service.read({ peerId }), { status: 'ready', items: [item], nextCursor: null });
  assert.equal(openStore.mock.callCount(), 1);

  await service.invalidate();
  assert.equal(store.close.mock.callCount(), 1);
  assert.deepEqual(await service.initialize(), { status: 'initialized' });
  assert.deepEqual(openStore.mock.calls.map(call => call.arguments), [[profileId], [profileId]]);
  assert.equal(initializeStore.mock.callCount(), 1);
  assert.equal(onBadgeChanged.mock.callCount(), 3);
});

test('initialization never writes on unavailable storage or recovery errors', async t => {
  for (const errorCode of [null, 'DM_STORAGE_RECOVERY_REQUIRED', 'DM_STORAGE_UNAVAILABLE']) {
    const { service, openStore, initializeStore } = fixture(t, {
      async openStore() {
        if (errorCode !== null) throw storageError(errorCode);
        return null;
      },
    });
    t.after(() => service.close());
    assert.deepEqual(await service.initialize(), { status: 'unavailable' }, errorCode ?? 'missing native store');
    assert.equal(openStore.mock.callCount(), 1);
    assert.equal(initializeStore.mock.callCount(), 0);
  }
});

for (const [reason, revoke] of [['permission revocation', 'deny'], ['a profile change', 'changeProfile']]) {
  test(`initialization never creates a store after ${reason}`, { timeout: 3000 }, async t => {
    const entered = Promise.withResolvers();
    const release = Promise.withResolvers();
    const setup = fixture(t, {
      async openStore() {
        entered.resolve();
        await release.promise;
        throw storageError('DM_STORAGE_UNINITIALIZED');
      },
    });
    t.after(() => setup.service.close());

    const pending = setup.service.initialize();
    await entered.promise;
    setup[revoke]();
    release.resolve();
    assert.deepEqual(await pending, { status: 'locked' });
    assert.equal(setup.initializeStore.mock.callCount(), 0);
  });

  test(`initialization suppresses results and closes the newly created handle after ${reason}`, { timeout: 3000 }, async t => {
    const entered = Promise.withResolvers();
    const release = Promise.withResolvers();
    const setup = fixture(t, {
      async openStore() { throw storageError('DM_STORAGE_UNINITIALIZED'); },
      async initializeStore() {
        entered.resolve();
        await release.promise;
        return setup.store;
      },
    });
    t.after(() => setup.service.close());

    const pending = setup.service.initialize();
    await entered.promise;
    try {
      assert.deepEqual(await setup.service.read({ peerId }), { status: 'busy' });
      assert.deepEqual(await setup.service.initialize(), { status: 'busy' });
      setup[revoke]();
    } finally {
      release.resolve();
    }
    assert.deepEqual(await pending, { status: 'locked' });
    assert.deepEqual(setup.initializeStore.mock.calls.map(call => call.arguments), [[profileId]]);
    await setup.service.invalidate();
    assert.equal(setup.store.close.mock.callCount(), 1);
    assert.equal(setup.store.readIncomingHistory.mock.callCount(), 0);
  });
}

test('a second read is busy and a changed identity suppresses the completed storage page', { timeout: 3000 }, async t => {
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const setup = fixture(t);
  t.after(() => setup.service.close());
  setup.store.readIncomingHistory.mock.mockImplementation(async () => {
    entered.resolve();
    await release.promise;
    return { items: [item], nextCursor: storageCursor };
  });

  const pending = setup.service.read({ peerId, cursor: null });
  await entered.promise;
  try {
    assert.deepEqual(await setup.service.read({ peerId: otherPeerId, cursor: null }), { status: 'busy' });
    setup.changeProfile();
  } finally {
    release.resolve();
  }

  assert.deepEqual(await pending, { status: 'locked' });
  assert.equal(setup.store.close.mock.callCount(), 1);
});

test('invalidation fences pending reads before asynchronous cleanup finishes', { timeout: 3000 }, async t => {
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const setup = fixture(t);
  t.after(() => setup.service.close());
  setup.store.readIncomingHistory.mock.mockImplementation(async () => {
    entered.resolve();
    await release.promise;
    return { items: [item], nextCursor: storageCursor };
  });

  const pending = setup.service.read({ peerId, cursor: null });
  await entered.promise;
  const invalidated = setup.service.invalidate();
  release.resolve();
  assert.deepEqual(await pending, { status: 'locked' });
  await invalidated;
  assert.equal(setup.store.close.mock.callCount(), 1);
  assert.equal(setup.openStore.mock.callCount(), 1);
});

test('a failed store close fences subsequent reads and prevents reopening', async t => {
  const { service, store, openStore } = fixture(t);
  store.close.mock.mockImplementation(async () => { throw new Error('synthetic close error'); });

  assert.equal((await service.read({ peerId, cursor: null })).status, 'ready');
  await Promise.allSettled([service.invalidate()]);
  assert.deepEqual(await service.read({ peerId, cursor: null }), { status: 'unavailable' });
  assert.equal(openStore.mock.callCount(), 1);
  assert.equal(store.close.mock.callCount(), 1);
  await Promise.allSettled([service.close()]);
});

test('opaque cursors are peer and profile scoped and results expose only public fields', async t => {
  const { service, store, openStore, changeProfile } = fixture(t);
  t.after(() => service.close());
  store.readIncomingHistory.mock.mockImplementation(async ({ cursor }) => ({
    items: [{ ...item, receipt: Buffer.from('synthetic receipt'), privateMetadata: true }],
    nextCursor: cursor === null ? storageCursor : null,
  }));

  const first = await service.read({ peerId, cursor: null });
  const second = await service.read({ peerId: otherPeerId, cursor: null });
  for (const result of [first, second]) {
    assert.deepEqual(Object.keys(result).sort(), ['items', 'nextCursor', 'status']);
    assert.equal(result.status, 'ready');
    assert.deepEqual(result.items, [item]);
    assert.match(result.nextCursor, /^[0-9a-f]{32}$/);
  }
  assert.notEqual(first.nextCursor, second.nextCursor);
  assert.deepEqual(openStore.mock.calls[0].arguments, [profileId]);
  assert.deepEqual(store.readIncomingHistory.mock.calls.map(call => call.arguments), [
    [{ profileId, peerId, cursor: null, limit: 25 }],
    [{ profileId, peerId: otherPeerId, cursor: null, limit: 25 }],
  ]);

  assert.deepEqual(await service.read({ peerId: otherPeerId, cursor: first.nextCursor }), { status: 'invalid-request' });
  assert.equal(store.readIncomingHistory.mock.callCount(), 2);
  assert.deepEqual(await service.read({ peerId, cursor: first.nextCursor }),
    { status: 'ready', items: [item], nextCursor: null });
  assert.deepEqual(store.readIncomingHistory.mock.calls[2].arguments,
    [{ profileId, peerId, cursor: storageCursor, limit: 25 }]);

  changeProfile();
  assert.deepEqual(await service.read({ peerId: otherPeerId, cursor: second.nextCursor }), { status: 'invalid-request' });
  assert.equal(store.readIncomingHistory.mock.callCount(), 3);
});

test('chronological archive pagination keeps sort keys private and does not expose a historical send status', async t => {
  const { service, store } = fixture(t);
  t.after(() => service.close());
  const before = '00000000000005001' + messageId;
  const timeline = t.mock.fn(async ({ cursor, mayRead }) => {
    assert.equal(mayRead(), true);
    if (cursor !== null) {
      assert.deepEqual(cursor, { phase: 'chronological', before });
      return { items: [{ ...item, messageId: id('f'), sequence: null }], nextCursor: null };
    }
    return { items: [{ ...item, direction: 'outgoing', historyImported: true, sequence: null, sentAtMs: 500 }],
      nextCursor: { phase: 'chronological', before } };
  });
  store.transaction = async callback => callback({ readConversationTimeline: timeline,
    readIncomingHistory() { assert.fail('an archive cursor reached the older inbox reader'); } });
  const first = await service.read({ peerId, cursor: null });
  assert.equal(first.status, 'ready');
  assert.match(first.nextCursor, /^[a-f0-9]{32}$/);
  assert.deepEqual(first.items, [{ ...item, sequence: null, direction: 'outgoing', sentAtMs: 500 }]);
  assert.deepEqual(await service.read({ peerId: otherPeerId, cursor: first.nextCursor }), { status: 'invalid-request' });
  const second = await service.read({ peerId, cursor: first.nextCursor });
  assert.equal(second.nextCursor, null);
  assert.deepEqual(second.items, [{ ...item, messageId: id('f'), sequence: null }]);
  assert.equal(timeline.mock.callCount(), 2);
});

test('invalid read parameters do not open a database and close permanently revokes reads', async t => {
  const { service, store, openStore } = fixture(t);
  for (const input of [
    null, [], {}, { peerId: id('A'), cursor: null }, { peerId, cursor: null, limit: 80 },
    { peerId, cursor: storageCursor }, { peerId, cursor: '' },
    { peerId, cursor: 'F'.repeat(32) }, { peerId, cursor: '1'.repeat(32) },
  ]) {
    assert.deepEqual(await service.read(input), { status: 'invalid-request' });
  }
  assert.equal(openStore.mock.callCount(), 0);
  assert.equal(store.readIncomingHistory.mock.callCount(), 0);
  await service.close();
  assert.deepEqual(await service.read({ peerId, cursor: null }), { status: 'unavailable' });
  assert.equal(openStore.mock.callCount(), 0);
});


test('list cursors are opaque and scoped to the active profile and the list operation', async t => {
  const { service, store, changeProfile } = fixture(t);
  store.listIncomingConversations.mock.mockImplementation(async ({ cursor }) => ({
    peers: cursor === null ? [otherPeerId] : [peerId],
    nextCursor: cursor === null ? otherPeerId : null,
    privateData: item,
  }));
  assert.deepEqual(await service.list({ profileId, cursor: null }), { status: 'invalid-request' });
  const first = await service.list({ cursor: null });
  assert.match(first.nextCursor, /^[a-f0-9]{32}$/);
  assert.deepEqual(first, { status: 'ready', peers: [otherPeerId], nextCursor: first.nextCursor });
  assert.deepEqual(await service.read({ peerId, cursor: first.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual(await service.list({ cursor: first.nextCursor }),
    { status: 'ready', peers: [peerId], nextCursor: null });
  assert.deepEqual(store.listIncomingConversations.mock.calls.map(call => call.arguments), [
    [{ profileId, cursor: null, limit: 25 }], [{ profileId, cursor: otherPeerId, limit: 25 }],
  ]);
  changeProfile();
  assert.deepEqual(await service.list({ cursor: first.nextCursor }), { status: 'invalid-request' });
});

test('directory cursors cannot cross sections, conversations, or an invalidated foreground epoch', async t => {
  const listPairs = t.mock.fn(async () => []);
  const setup = fixture(t, {
    async openStore() {
      return { ...setup.store, async transaction(callback) {
        return callback({ listFriendsPairPeers: listPairs, getState: async () => null });
      } };
    },
  });
  t.after(() => setup.service.close());
  assert.deepEqual(await setup.service.friends({ profileId }), { status: 'invalid-request' });
  assert.equal(listPairs.mock.callCount(), 0);
  setup.store.listIncomingConversations.mock.mockImplementation(async () => ({ peers: [peerId], nextCursor: peerId }));
  const conversations = await setup.service.list({ cursor: null });
  assert.ok(conversations.nextCursor);
  assert.deepEqual(await setup.service.friends({ cursor: conversations.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual(await setup.service.requests({ cursor: conversations.nextCursor }), { status: 'invalid-request' });
  assert.equal(listPairs.mock.callCount(), 0);
  // Revocation also drops directory-independent history cursors before a new read.
  await setup.service.invalidate();
  assert.deepEqual(await setup.service.list({ cursor: conversations.nextCursor }), { status: 'invalid-request' });
});

test('an older native module without directory enumeration leaves history cursors intact', async t => {
  const setup = fixture(t, {
    async openStore() {
      return { ...setup.store, async transaction(callback) {
        return callback({ listFriendsPairPeers() { throw storageError('DM_FRIENDS_DIRECTORY_UNAVAILABLE'); } });
      } };
    },
  });
  t.after(() => setup.service.close());
  setup.store.listIncomingConversations.mock.mockImplementation(async ({ cursor }) =>
    cursor === null ? { peers: [peerId], nextCursor: peerId } : { peers: [profileId], nextCursor: null });
  const first = await setup.service.list({ cursor: null });
  assert.ok(first.nextCursor);
  assert.deepEqual(await setup.service.friends({ cursor: null }), { status: 'unavailable' });
  assert.deepEqual(await setup.service.list({ cursor: first.nextCursor }),
    { status: 'ready', peers: [profileId], nextCursor: null });
  assert.equal(setup.openStore.mock.callCount(), 1);
  assert.equal(setup.store.close.mock.callCount(), 0);
});

function conversationFixture(t, onBadgeChanged, readOutgoingHistoryDelivery, mixedRemoval) {
  let storageRows = new Map();
  const mailboxes = new Map();
  let owner = profileId;
  let lifecycleSigner;
  let foreground = true;
  const aliasWrite = t.mock.fn(async () => {});
  const identityConfirmationWrite = t.mock.fn(async () => {});
  const markWrite = t.mock.fn(async () => {});
  const draftWrite = t.mock.fn(async () => {});
  const hiddenWrite = t.mock.fn(async () => {});
  const removalWrite = t.mock.fn(async () => {});
  const clearWrite = t.mock.fn(async () => {});
  const preferencesWrite = t.mock.fn(async () => {});
  const pairWrite = t.mock.fn(async () => {});
  const scanPairs = t.mock.fn(async () => {});
  const activityRead = t.mock.fn(async ({ profileId }) => {
    return [...mailboxes].filter(([key]) => key.startsWith(profileId + '.')).reduce((total, [, value]) => total + value.head, 0);
  });
  let now = 100_000;
  const indexedMessageId = sequence => sequence.toString(16).padStart(64, '0');
  const deletionKey = (profileId, peerId, messageId) => 'archive-deleted:' + profileId + '.' + peerId + '.' + messageId;
  const bookmarkPrefix = (profileId, peerId) => 'bookmark:' + profileId + '.' + peerId + '.';
  const page = t.mock.fn(async ({ profileId, peerId, cursor, limit, includeCoverage }) => {
    const mailbox = mailboxes.get(profileId + '.' + peerId);
    if (!mailbox) return { items: [item], nextCursor: cursor ? null : storageCursor };
    const sequences = mailbox.sequences.filter(sequence => !cursor || sequence < Number(cursor.before));
    const coverage = sequences.slice(0, limit);
    const result = {
      items: coverage.filter(sequence => !storageRows.has(deletionKey(profileId, peerId, indexedMessageId(sequence))))
        .map(sequence => {
          const messageId = indexedMessageId(sequence);
          const row = { ...item, sequence, messageId };
          if (storageRows.has(bookmarkPrefix(profileId, peerId) + messageId)) row.bookmarked = true;
          return row;
        }),
      nextCursor: sequences.length > limit ? { phase: 'recent', before: String(sequences[limit - 1]).padStart(16, '0') } : null,
    };
    if (includeCoverage) result.coverage = coverage;
    return result;
  });
  const store = {
    readIncomingHistory: page,
    async transaction(callback) {
      const rows = new Map(storageRows);
      const tx = {
        readIncomingHistory: page,
        ...(readOutgoingHistoryDelivery && { readConversationTimeline: async () => null, readOutgoingHistoryDelivery }),
        ...mixedRemoval,
        async readConversationActivity() { return 0; },
        readInboxActivityHead: activityRead,
        async listIncomingConversations({ profileId, cursor, limit }) {
          const prefix = profileId + '.';
          const peers = [...mailboxes.keys()].filter(key => key.startsWith(prefix)).map(key => key.slice(prefix.length))
            .filter(peerId => !cursor || peerId < cursor).sort().reverse();
          return { peers: peers.slice(0, limit), nextCursor: peers.length > limit ? peers[limit - 1] : null };
        },
        async readIncomingUnread({ profileId, peerId }) {
          const key = profileId + '.' + peerId;
          const mailbox = mailboxes.get(key);
          const progress = { head: mailbox?.head ?? 0, readThrough: rows.get('read:' + key) ?? 0 };
          if (!mailbox || !rows.has('archive-index-deleted:' + key)) return progress;
          const visible = mailbox.sequences.filter(sequence => sequence > progress.readThrough &&
            !rows.has(deletionKey(profileId, peerId, indexedMessageId(sequence))));
          return { ...progress, unread: visible.length, firstUnread: visible.at(-1) ?? null };
        },
        async removeIncomingHistory({ profileId, peerId, messageId }) {
          const key = deletionKey(profileId, peerId, messageId);
          if (rows.has(key)) return true;
          const mailbox = mailboxes.get(profileId + '.' + peerId);
          if (!mailbox?.sequences.some(sequence => indexedMessageId(sequence) === messageId)) return false;
          rows.set(key, true);
          rows.delete(bookmarkPrefix(profileId, peerId) + messageId);
          rows.set('archive-index-deleted:' + profileId + '.' + peerId, true);
          await removalWrite();
          return true;
        },
        async clearIncomingHistory({ profileId, peerId, mayContinue }) {
          const mailbox = mailboxes.get(profileId + '.' + peerId);
          if (mailbox) {
            for (const sequence of mailbox.sequences) {
              const messageId = indexedMessageId(sequence);
              rows.set(deletionKey(profileId, peerId, messageId), true);
              rows.delete(bookmarkPrefix(profileId, peerId) + messageId);
            }
            rows.set('archive-index-deleted:' + profileId + '.' + peerId, true);
            rows.set('read:' + profileId + '.' + peerId, mailbox.head);
          }
          await clearWrite();
          if (!mayContinue()) throw Object.assign(new Error('fixture revoke'), { code: 'DM_HISTORY_CLEAR_REVOKED' });
        },
        async setIncomingBookmark({ profileId, peerId, messageId, bookmarked }) {
          const mailbox = mailboxes.get(profileId + '.' + peerId);
          if (!mailbox?.sequences.some(sequence => indexedMessageId(sequence) === messageId) ||
              rows.has(deletionKey(profileId, peerId, messageId))) return false;
          const key = bookmarkPrefix(profileId, peerId) + messageId;
          if (bookmarked) rows.set(key, true);
          else rows.delete(key);
          return true;
        },
        async listIncomingBookmarks({ profileId, peerId, cursor, limit }) {
          const prefix = bookmarkPrefix(profileId, peerId);
          const ids = [...rows.keys()].filter(key => key.startsWith(prefix)).map(key => key.slice(prefix.length))
            .filter(id => cursor === null || id < cursor).sort().reverse();
          return {
            items: ids.slice(0, limit).map(messageId => ({
              ...item, messageId, sequence: Number.parseInt(messageId, 16), bookmarked: true,
            })),
            nextCursor: ids.length > limit ? ids[limit - 1] : null,
          };
        },
        async markIncomingRead({ profileId, peerId, through }) {
          const key = 'read:' + profileId + '.' + peerId;
          if (through > (rows.get(key) ?? 0)) {
            rows.set(key, through);
            await markWrite(through);
          }
        },
        async getState(namespace, key) {
          const value = rows.get(namespace + ':' + key);
          return value === undefined ? null : Buffer.from(value);
        },
        async putState(namespace, key, value) {
          rows.set(namespace + ':' + key, Buffer.from(value));
          if (namespace === 'friends-contact-alias') await aliasWrite();
          if (namespace === 'friends-contact-verification') await identityConfirmationWrite();
          if (namespace === 'friends-conversation-draft') await draftWrite(value);
          if (namespace === 'friends-contact-hidden') await hiddenWrite(value);
          if (namespace === 'friends-notification-preferences') await preferencesWrite(key, value);
          if (namespace === 'friends-pair') await pairWrite(key, value);
        },
        async removeState(namespace, key) { rows.delete(namespace + ':' + key); },
        async listFriendsPairPeers(local, before, limit) {
          await scanPairs();
          const prefix = 'friends-pair:' + local + '.';
          return [...rows.keys()].filter(key => key.startsWith(prefix))
            .map(key => key.slice(prefix.length)).filter(key => !before || key < before)
            .sort().reverse().slice(0, limit);
        },
        async insertState(namespace, key, value) {
          assert.equal(await this.getState(namespace, key), null);
          await this.putState(namespace, key, value);
        },
      };
      const result = await callback(tx);
      storageRows = rows;
      return result;
    },
    async close() {},
  };
  const openStore = t.mock.fn(async () => store);
  function start(messaging, attachmentFiles, onTimelineChanged, readRelayDiagnostics, readRelaySelectionMissing, fetchLinkPreview,
    readRelaySelectionDevice, typingPriority, enableTypingPriorityCandidate = false) {
    const service = createFriendsHistoryService({
      async readIdentity() { return { profileId: owner }; },
      openStore,
      mayRead: () => foreground,
      now: () => now,
      onBadgeChanged,
      onTimelineChanged,
      messaging,
      typingPriority,
      enableTypingPriorityCandidate,
      attachmentFiles,
      readRelayDiagnostics,
      readRelaySelectionMissing,
      readRelaySelectionDevice,
      fetchLinkPreview,
      signLifecycleClosure: lifecycleSigner,
    });
    t.after(() => service.close());
    return service;
  }
  function peer() {
    const root = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
    return { root, id: friendsProfileIdForRoot(root) };
  }
  async function setFriend(contact, friendSinceMs, blocked = false) {
    const pairStore = new FriendsPairStore({ storage: store, localProfileId: owner });
    const previous = await pairStore.readPair(owner, contact.id);
    const changedAtMs = friendSinceMs ?? previous.pair.changedAtMs + 1;
    const requests = friendSinceMs === null
      ? previous.pair.requests.map(request => ({ ...request, status: 'closed' }))
      : [...(previous?.pair.requests ?? []), {
        requestId: id(previous ? 'f' : 'e'), requestDigest: id('d'),
        issuedAtMs: friendSinceMs - 1, expiresAtMs: now + 1,
        senderProfileId: owner, recipientProfileId: contact.id, status: 'accepted',
      }];
    assert.equal(await pairStore.compareAndSetPair(owner, contact.id, previous, {
      peerRoot: contact.root, peerTrust: 'tofu',
      pair: { localProfileId: owner, peerProfileId: contact.id, blocked, friendSinceMs, changedAtMs, requests,
        closedThroughMs: friendSinceMs === null ? changedAtMs : previous?.pair.closedThroughMs ?? 0,
        revision: (previous?.pair.revision ?? 0) + 1 },
    }), true);
  }
  return {
    start, peer, setFriend, page, aliasWrite, identityConfirmationWrite, markWrite, draftWrite, hiddenWrite, removalWrite, clearWrite, preferencesWrite, pairWrite,
    scanPairs, activityRead, openStore, store, indexedMessageId,
    setLifecycleSigner(value) { lifecycleSigner = value; },
    switchProfile(value = otherProfileId) { owner = value; },
    setForeground(value) { foreground = value; },
    setTime(value) { now = value; },
    writeAliasRecord(peerId, record) { storageRows.set('friends-contact-alias:' + owner + '.' + peerId, record); },
    writePreferencesRecord(peerId, record) {
      storageRows.set('friends-notification-preferences:' + owner + '.' + (peerId ?? 'global'), record);
    },
    setMailbox(peerId, head, missing = []) {
      const sequences = Array.from({ length: head }, (_, offset) => head - offset);
      mailboxes.set(owner + '.' + peerId, { head, sequences: sequences.filter(sequence => !missing.includes(sequence)) });
    },
  };
}

test('opening another confirmed conversation waits for a pending draft and leaves it in the original conversation', async t => {
  const setup = conversationFixture(t);
  const original = setup.peer();
  const target = setup.peer();
  await setup.setFriend(original, 99_000);
  await setup.setFriend(target, 99_000);
  const service = setup.start();
  const first = await service.conversation({ peerId: original.id });
  const started = Promise.withResolvers();
  const release = Promise.withResolvers();
  setup.draftWrite.mock.mockImplementation(async () => { started.resolve(); await release.promise; });
  const text = 'Protected draft while a notification opens the other conversation';
  const saving = service.saveConversationDraft({ peerId: original.id, token: first.draftToken, text });
  await started.promise;
  let opened = false;
  const switching = service.conversation({ peerId: target.id }).then(result => { opened = true; return result; });
  try {
    await nextTurn();
    assert.equal(opened, false);
  } finally { release.resolve(); }
  assert.deepEqual(await saving, { status: 'saved' });
  const selected = await switching;
  assert.equal(selected.peerId, target.id);
  assert.notEqual(selected.draft, text);
  assert.equal((await service.conversation({ peerId: original.id })).draft, text);
});

test('a temporary text-only selection retains drafts and delivery while withholding permanent route actions', async t => {
  const setup = conversationFixture(t, undefined, async () => null, { async hasOutgoingReplyTarget() { return true; } });
  const friend = setup.peer();
  await setup.setFriend(friend, 99_000);
  let relay = false;
  let cohortReady = false;
  const forbidden = t.mock.fn(() => assert.fail('Temporary text-only scope reached a permanent route provider'));
  const stage = t.mock.fn(async () => ({ status: cohortReady ? 'staged' : 'temporary-devices-unavailable' }));
  const service = setup.start({ stage, authorizeReply: forbidden, stageTextMutation: forbidden, stageSharedPin: forbidden,
    fileOutbox: { authorizeLocal: forbidden } }, { pickSource: forbidden, queue: forbidden, directory: forbidden },
  undefined, forbidden, async () => relay);
  const open = () => service.conversation({ peerId: friend.id });
  const permanent = await open();
  assert.ok(permanent.attachmentToken);
  assert.equal(permanent.canReply, true);
  assert.equal(permanent.canSharePins, true);
  assert.equal(permanent.canMutateText, true);
  const text = 'Keep this conversation draft';
  assert.deepEqual(await service.saveConversationDraft({ peerId: friend.id, token: permanent.draftToken, text }), { status: 'saved' });

  relay = 'temporary-text';
  const temporary = await open();
  assert.equal(temporary.temporaryTextOnly, true);
  assert.equal(temporary.draft, text);
  assert.deepEqual(temporary.items, permanent.items);
  assert.ok(temporary.sendToken && temporary.deliveryToken);
  assert.equal(temporary.canReadSharedPins, true);
  for (const field of ['deliveryRouteMissing', 'canReply', 'attachmentToken', 'canSendGallery', 'canMutateText', 'canSharePins']) {
    assert.equal(temporary[field], undefined, field);
  }
  assert.deepEqual(await service.queueAttachment({ peerId: friend.id, token: permanent.attachmentToken }, () => true),
    { status: 'unavailable' });
  const replyTo = { direction: 'incoming', messageId: id('9') };
  assert.deepEqual(await service.sendConversation({ peerId: friend.id, token: temporary.sendToken, text, replyTo }),
    { status: 'unavailable' });
  assert.deepEqual(await service.sendConversation({ peerId: friend.id, token: temporary.sendToken, text }),
    { status: 'temporary-devices-unavailable' });
  const ready = await open();
  assert.equal(ready.draft, text);
  assert.deepEqual(ready.items, temporary.items);
  cohortReady = true;
  const sent = await service.sendConversation({ peerId: friend.id, token: ready.sendToken, text });
  assert.equal(sent.status, 'queued');
  assert.ok(sent.sendToken);
  assert.deepEqual(await service.sendConversation({ peerId: friend.id, token: sent.sendToken, text, replyTo }),
    { status: 'unavailable' });
  assert.equal(stage.mock.callCount(), 2);
  assert.equal(forbidden.mock.callCount(), 0);

  relay = false;
  const restored = await open();
  assert.equal(restored.temporaryTextOnly, undefined);
  assert.equal(restored.canReply, true);
  assert.ok(restored.attachmentToken);
});

test('an incompatible Relay TTL is disclosed while the protected text remains queued', async t => {
  const setup = conversationFixture(t);
  const friend = setup.peer();
  await setup.setFriend(friend, 99_000);
  const stage = t.mock.fn(async () => ({ status: 'relay-ttl-unsupported' }));
  const service = setup.start({ stage });
  const opened = await service.conversation({ peerId: friend.id });
  assert.match(opened.sendToken, /^[a-f0-9]{32}$/);
  const result = await service.sendConversation({ peerId: friend.id, token: opened.sendToken, text: 'Waiting for a compatible relay' });
  assert.equal(stage.mock.callCount(), 1);
  assert.equal(result.status, 'queued-relay-incompatible');
  assert.equal(typeof result.messageId, 'string');
});

test('conversation reports only a known missing Relay selection for this device and friend', async t => {
  const setup = conversationFixture(t);
  const friend = setup.peer();
  const other = setup.peer();
  await setup.setFriend(friend, 99_000);
  await setup.setFriend(other, 99_000);
  let localDevice = { profileId, deviceId: id('4') };
  const devices = { get: async owner => {
    assert.equal(owner, profileId);
    // A provider checking protected state must enter before the history writer.
    return setup.store.transaction(() => localDevice);
  } };
  const read = t.mock.fn(diagnostics.isFriendsRelaySelectionMissing);
  const stage = t.mock.fn(() => assert.fail('reading conversation status never stages a message'));
  const manualDiagnostics = t.mock.fn(() => assert.fail('opening a conversation never probes the Relay'));
  const service = setup.start({ stage }, undefined, undefined, manualDiagnostics, read, undefined, owner => devices.get(owner));
  const open = peerId => service.conversation({ peerId });
  const first = await open(friend.id);
  assert.equal(first.deliveryRouteMissing, true);
  assert.ok(first.sendToken);
  assert.ok(first.draftToken);
  await service.saveConversationDraft({ peerId: friend.id, token: first.draftToken, text: 'Keep the local draft' });
  const routes = new selections.FriendsRelaySelections({ storage: setup.store, localProfileId: profileId, clock: () => 100_000 });
  assert.equal((await routes.select({ localDeviceId: localDevice.deviceId, peerProfileId: friend.id, expectedRevision: 0,
    route: { origin: 'https://relay.pawtalk.net', relayId: id('5'), generationId: id('6'), tlsFingerprint: id('7') },
    requireCurrent: () => true })).status, 'selected');
  const selected = await open(friend.id);
  assert.equal(selected.deliveryRouteMissing, undefined);
  assert.equal(selected.draft, 'Keep the local draft');
  assert.equal((await open(other.id)).deliveryRouteMissing, true);
  localDevice = null;
  assert.equal((await open(friend.id)).deliveryRouteMissing, undefined, 'unknown device is not a missing choice');
  devices.get = async () => { throw new Error('protected device identity unavailable'); };
  const unavailable = await open(friend.id);
  assert.equal(unavailable.status, 'ready');
  assert.equal(unavailable.deliveryRouteMissing, undefined);
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  devices.get = async () => { entered.resolve(); return release.promise; };
  const opening = open(other.id);
  await entered.promise;
  setup.setForeground(false);
  release.resolve({ profileId, deviceId: id('4') });
  assert.deepEqual(await opening, { status: 'locked' });
  const count = read.mock.callCount();
  assert.equal((await open(friend.id)).status, 'locked');
  assert.equal(read.mock.callCount(), count);
  assert.equal(stage.mock.callCount(), 0);
  assert.equal(manualDiagnostics.mock.callCount(), 0);
});

test('the first-contact outbox resumes the saved intent and aborts before closing storage', async t => {
  const setup = conversationFixture(t);
  const owner = setup.peer();
  const peer = setup.peer();
  setup.switchProfile(owner.id);
  const requestId = id('b');
  const route = { origin: 'https://relay.pawtalk.net', relayId: id('c'), generationId: id('d'), tlsFingerprint: id('e') };
  const signature = Buffer.alloc(64, 1).toString('base64url');
  const intent = { localProfileId: owner.id, localDeviceId: id('1'), peerProfileId: peer.id, peerDeviceId: id('2'),
    relayId: route.relayId, generationId: route.generationId, friendCode: Buffer.alloc(32, 2).toString('base64url'),
    proof: { requestId, senderProfileId: owner.id, senderRoot: owner.root, recipientProfileId: peer.id,
      issuedAtMs: 99_999, expiresAtMs: 110_000, signature },
    peerCard: { version: 1, profileId: peer.id, profileRoot: peer.root, purpose: 'friend-request',
      issuedAtMs: 99_900, expiresAtMs: 110_000, routes: [route], signature },
    expectedPairRevision: 0, admissionExpiresAtMs: 110_000, issuedNotBeforeMs: 99_900 };
  await firstContactIntents.saveFirstContactIntent({ storage: setup.store, intent });

  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const events = [];
  const watchdog = setTimeout(() => entered.reject(new Error('First-contact worker did not start')), 2500);
  t.after(() => { clearTimeout(watchdog); release.resolve(); });
  setup.store.close = async () => { events.push('closed'); };
  const service = setup.start({ firstContactRequests: {
    async openWorker({ profileId, signal, requireCurrent }) {
      assert.equal(profileId, owner.id);
      assert(requireCurrent());
      return { async resume(input) {
        entered.resolve(input);
        assert.equal(input.signal, signal);
        await release.promise;
        assert.equal(requireCurrent(), false);
        events.push('worker stopped');
        return { status: 'waiting-for-prekeys' };
      } };
    },
  } });
  await service.resumeOutbox();
  const input = await entered.promise;
  clearTimeout(watchdog);
  assert.equal(input.requestId, requestId);
  setup.setForeground(false);
  const closed = service.invalidate();
  try {
    assert(input.signal.aborted);
    assert.deepEqual(events, []);
  } finally {
    release.resolve();
  }
  await closed;
  assert.deepEqual(events, ['worker stopped', 'closed']);
});

test('Requests exposes only unprepared first-contact intents and exact local cancellation cannot withdraw a prepared packet', async t => {
  const setup = conversationFixture(t);
  const owner = setup.peer();
  const peer = setup.peer();
  setup.switchProfile(owner.id);
  const route = { origin: 'https://relay.pawtalk.net', relayId: id('c'), generationId: id('d'), tlsFingerprint: id('e') };
  const signature = Buffer.alloc(64, 1).toString('base64url');
  const makeIntent = requestId => ({ localProfileId: owner.id, localDeviceId: id('1'), peerProfileId: peer.id,
    peerDeviceId: id('2'), relayId: route.relayId, generationId: route.generationId,
    friendCode: Buffer.alloc(32, 2).toString('base64url'),
    proof: { requestId, senderProfileId: owner.id, senderRoot: owner.root, recipientProfileId: peer.id,
      issuedAtMs: 99_999, expiresAtMs: 110_000, signature },
    peerCard: { version: 1, profileId: peer.id, profileRoot: peer.root, purpose: 'friend-request',
      issuedAtMs: 99_900, expiresAtMs: 110_000, routes: [route], signature },
    expectedPairRevision: 0, admissionExpiresAtMs: 110_000, issuedNotBeforeMs: 99_900 });
  const firstId = id('3');
  const secondId = id('4');
  await firstContactIntents.saveFirstContactIntent({ storage: setup.store, intent: makeIntent(firstId) });
  const temporary = makeIntent(secondId);
  temporary.peerCard.routes = [];
  temporary.temporaryRoom = { serverId: 'c'.repeat(32), endpointId: id('5'), authorityId: id('6') };
  await firstContactIntents.saveFirstContactIntent({ storage: setup.store, intent: temporary });
  const service = setup.start();
  assert.equal((await service.requests({ cursor: null, query: id('f') })).rows.length, 0);
  const listed = await service.requests({ cursor: null, query: peer.id.slice(0, 8) });
  assert.equal(listed.status, 'ready');
  const locals = listed.rows.filter(row => row.pendingLocal);
  assert.equal(locals.length, 2);
  assert(locals.every(row => row.peerId === peer.id && row.direction === 'outgoing' &&
    /^[a-f0-9]{32}$/.test(row.cancelToken) && !Object.hasOwn(row, 'requestId') && !Object.hasOwn(row, 'localDeviceId')));
  assert.deepEqual(await service.cancelLocalRequest({ peerId: id('f'), token: locals[0].cancelToken }),
    { status: 'invalid-request' });
  assert.deepEqual(await service.cancelLocalRequest({ peerId: peer.id, token: locals[0].cancelToken, extra: true }),
    { status: 'invalid-request' });
  await setup.store.transaction(tx => tx.putState('friends-proof-outbox',
    [owner.id, peer.id, 'request', firstId].join('.'), Buffer.from('prepared')));
  const raced = await service.cancelLocalRequest({ peerId: peer.id, token: locals[0].cancelToken });
  assert.equal(raced.status, 'already-prepared');
  assert.equal((await firstContactIntents.listFirstContactIntents({ storage: setup.store, localProfileId: owner.id })).length, 2);
  const refreshed = await service.requests({ cursor: null });
  assert.equal(refreshed.rows.filter(row => row.pendingLocal).length, 1);
  assert.deepEqual(await service.cancelLocalRequest({ peerId: peer.id, token: refreshed.rows.find(row => row.pendingLocal).cancelToken }),
    { status: 'cancelled' });
  assert.equal((await firstContactIntents.listFirstContactIntents({ storage: setup.store, localProfileId: owner.id })).length, 1);
  setup.setForeground(false);
  await service.invalidate();
  assert.deepEqual(await service.cancelLocalRequest({ peerId: peer.id, token: locals[1].cancelToken }), { status: 'locked' });
});

test('first-contact polling keeps one foreground receiver and publishes only committed changes', { timeout: 5000 }, async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const badge = t.mock.fn();
  const timeline = t.mock.fn();
  const setup = conversationFixture(t, badge);
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  t.after(() => release.resolve());
  const events = [];
  const scopes = [];
  const polls = [];
  setup.store.close = async () => { events.push('store closed'); };
  const service = setup.start({ firstContactRequests: { async openReceiver(scope) {
    scopes.push(scope);
    const pollCount = () => polls.filter(item => item === scope).length;
    return {
      async poll() {
        polls.push(scope);
        await scope.storage.transaction(tx => tx.getState('fixture-receiver', profileId));
        if (scopes.length > 1) return { committed: 0 };
        if (pollCount() === 1) return { committed: 0, more: true };
        if (pollCount() === 2) return { committed: 1 };
        entered.resolve();
        await release.promise;
        events.push('poll released');
        return { committed: 1, more: true };
      },
      close() { events.push('receiver closed'); },
    };
  } } }, undefined, timeline);

  await service.resumeOutbox();
  await nextTurn();
  assert.equal(scopes.length, 1);
  assert.equal(scopes[0].profileId, profileId);
  assert.equal(scopes[0].requireCurrent(), true);
  assert.notEqual(scopes[0].storage, setup.store, 'receiver must retain the scoped writer');
  assert.deepEqual(polls, [scopes[0]]);
  assert.equal(timeline.mock.callCount(), 0);

  await service.resumeOutbox();
  t.mock.timers.tick(99);
  await nextTurn();
  assert.equal(polls.length, 1, 'foreground wake cannot skip the bounded next-page delay');
  t.mock.timers.tick(151);
  await nextTurn();
  assert.deepEqual(polls, [scopes[0], scopes[0]]);
  assert.equal(badge.mock.callCount(), 1);
  assert.equal(timeline.mock.callCount(), 1);

  t.mock.timers.tick(4999);
  await nextTurn();
  assert.equal(polls.length, 2, 'a completed sweep waits for normal polling');
  await service.resumeOutbox();
  await entered.promise;
  assert.deepEqual(polls, [scopes[0], scopes[0], scopes[0]]);
  setup.setForeground(false);
  const retired = service.invalidate();
  assert.equal(scopes[0].signal.aborted, true);
  assert.deepEqual(events, ['receiver closed'], 'lock stops the mailbox but joins its pending poll');
  assert.throws(() => scopes[0].storage.transaction(() => assert.fail('revoked writer')), { status: 'locked' });
  release.resolve();
  await retired;
  t.mock.timers.tick(60_000);
  await nextTurn();
  assert.deepEqual(events, ['receiver closed', 'poll released', 'store closed']);
  assert.equal(polls.length, 3);
  assert.equal(badge.mock.callCount(), 1);
  assert.equal(timeline.mock.callCount(), 1, 'late results cannot notify after lock');

  setup.setForeground(true);
  await service.resumeOutbox();
  await nextTurn();
  assert.equal(scopes.length, 2);
  assert.equal(scopes[1].signal.aborted, false);
  assert.notEqual(scopes[1].storage, scopes[0].storage);
  assert.equal(polls.at(-1), scopes[1]);
  await service.close();
  assert.deepEqual(events.slice(-2), ['receiver closed', 'store closed'], 'cancel an idle wait before closing its store');
});

test('first-contact provider is dormant when absent and closes a late receiver before the store', { timeout: 5000 }, async t => {
  const setup = conversationFixture(t);
  const dormant = setup.start({ firstContactRequests: {} });
  await dormant.resumeOutbox();
  assert.equal(setup.openStore.mock.callCount(), 0);
  await dormant.close();
  const opening = Promise.withResolvers();
  const release = Promise.withResolvers();
  t.after(() => release.resolve());
  const events = [];
  const poll = t.mock.fn(async () => ({ committed: 1 }));
  setup.store.close = async () => { events.push('store closed'); };
  const service = setup.start({ firstContactRequests: { async openReceiver(scope) {
    opening.resolve(scope);
    await release.promise;
    events.push('factory returned');
    return { poll, close() { events.push('receiver closed'); } };
  } } });
  await service.resumeOutbox();
  const scope = await opening.promise;
  setup.setForeground(false);
  const retired = service.invalidate();
  assert.equal(scope.signal.aborted, true);
  assert.deepEqual(events, []);
  release.resolve();
  await retired;
  assert.deepEqual(events, ['factory returned', 'receiver closed', 'store closed']);
  assert.equal(poll.mock.callCount(), 0);
});

test('foreground response polling advances a bounded sweep and joins a late result on lock', { timeout: 5000 }, async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const badge = t.mock.fn();
  const timeline = t.mock.fn();
  const setup = conversationFixture(t, badge);
  const badPeer = setup.peer();
  const acceptedPeer = setup.peer();
  const latePeer = setup.peer();
  const requestId = 'e'.repeat(64);
  const nextCursor = Object.freeze({ test: 'next page' });
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  t.after(() => release.resolve());

  const list = t.mock.fn(async ({ cursor, store, requireCurrent }) => {
    assert.equal(requireCurrent(), true);
    assert.notEqual(store, setup.store);
    return cursor === null
      ? { items: [badPeer, acceptedPeer].map(peer => ({ peerProfileId: peer.id, requestId })), nextCursor }
      : { items: [{ peerProfileId: latePeer.id, requestId }], nextCursor: null };
  });
  const receive = t.mock.fn(async ({ peerId, signal }) => {
    if (peerId === badPeer.id) throw new Error('route temporarily unavailable');
    if (peerId === latePeer.id) {
      entered.resolve(signal);
      await release.promise;
    }
    return { status: 'committed', decision: 'friends' };
  });
  const pollIncoming = t.mock.fn(async () => ({ committed: 0 }));
  const service = setup.start({
    firstContactRequests: { openReceiver: () => ({ poll: pollIncoming, close() {} }) },
    requestActions: {
      resolveRequest() { assert.fail('polling cannot resolve a request locally'); },
      submitResolution() { assert.fail('empty response outbox cannot send'); },
      listPendingResolutions: async () => ({ items: [], nextCursor: null }),
      listIncomingResolutions: list,
      receiveResolution: receive,
    },
  }, undefined, timeline);

  await service.resumeOutbox();
  await nextTurn();
  assert.deepEqual(receive.mock.calls.map(call => call.arguments[0].peerId), [badPeer.id, acceptedPeer.id]);
  assert.equal(timeline.mock.callCount(), 1);
  assert.equal(badge.mock.callCount(), 1);
  t.mock.timers.tick(250);
  const signal = await entered.promise;
  assert.equal(list.mock.calls[1].arguments[0].cursor, nextCursor);
  const incomingBeforeWake = pollIncoming.mock.callCount();
  await service.resumeOutbox();
  await nextTurn();
  assert.equal(pollIncoming.mock.callCount(), incomingBeforeWake + 1, 'a slow response route must not delay incoming requests');
  setup.setForeground(false);
  const retired = service.invalidate();
  assert.equal(signal.aborted, true);
  release.resolve();
  await retired;
  assert.equal(timeline.mock.callCount(), 1);
  assert.equal(badge.mock.callCount(), 1);
});

test('a receiver that cannot open yet retries within the same foreground lease', { timeout: 5000 }, async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const setup = conversationFixture(t);
  const scopes = [];
  const poll = t.mock.fn(async () => ({ committed: 0, more: false }));
  const close = t.mock.fn();
  const service = setup.start({ firstContactRequests: { async openReceiver(scope) {
    scopes.push(scope);
    if (scopes.length === 1) throw new Error('Signal state not ready');
    return { poll, close };
  } } });
  await service.resumeOutbox();
  await nextTurn();
  assert.equal(scopes.length, 1);
  assert.equal(poll.mock.callCount(), 0);
  await service.resumeOutbox();
  await nextTurn();
  assert.equal(scopes.length, 2);
  assert.equal(scopes[1].signal, scopes[0].signal);
  assert.equal(scopes[1].storage, scopes[0].storage);
  assert.equal(poll.mock.callCount(), 1);
  await service.close();
  assert.equal(close.mock.callCount(), 1);
});

test('explicit outgoing removal and mixed clear preserve the legacy incoming request scope', async t => {
  const outgoingRemove = t.mock.fn(async () => true);
  const mixedClear = t.mock.fn(async ({ mayContinue }) => { assert.equal(mayContinue(), true); });
  const setup = conversationFixture(t, undefined, undefined, { removeOutgoingHistory: outgoingRemove, clearConversationHistory: mixedClear });
  const peer = setup.peer();
  const service = setup.start();
  const incoming = { peerId: peer.id, messageId: id('7') };
  assert.deepEqual(await service.remove(incoming), { status: 'none' });
  assert.equal(outgoingRemove.mock.callCount(), 0);
  for (const direction of [undefined, 'incoming', 'mixed']) {
    assert.deepEqual(await service.remove({ ...incoming, direction }), { status: 'invalid-request' });
  }
  assert.deepEqual(await service.remove({ ...incoming, direction: 'outgoing' }), { status: 'removed' });
  assert.deepEqual(outgoingRemove.mock.calls[0].arguments, [{ profileId, ...incoming }]);
  for (const scope of [undefined, 'outgoing', 'incoming']) {
    assert.deepEqual(await service.clear({ peerId: peer.id, scope }), { status: 'invalid-request' });
  }
  assert.deepEqual(await service.clear({ peerId: peer.id }), { status: 'cleared' });
  assert.equal(mixedClear.mock.callCount(), 0);
  assert.deepEqual(await service.clear({ peerId: peer.id, scope: 'conversation' }), { status: 'cleared' });
  assert.equal(mixedClear.mock.calls[0].arguments[0].profileId, profileId);
  assert.equal(mixedClear.mock.calls[0].arguments[0].peerId, peer.id);
  setup.setForeground(false);
  assert.deepEqual(await service.remove({ ...incoming, direction: 'outgoing' }), { status: 'locked' });
  assert.equal(outgoingRemove.mock.callCount(), 1);
});

test('global search includes outgoing-only former and blocked relationships and respects sender and dates', async t => {
  const dated = { messageId: id('7'), sequence: null, text: 'Private outgoing message', sentAtMs: 500,
    deliveryStatus: 'queued', direction: 'outgoing' };
  const readConversationTimeline = t.mock.fn(async input => {
    assert.equal(input.includeReceivedAt, true);
    assert.equal(input.localOnly, true);
    return input.peerId === friend.id ? { items: [dated], nextCursor: null } : null;
  });
  const setup = conversationFixture(t, undefined, undefined, { readConversationTimeline });
  const friend = setup.peer();
  const former = setup.peer();
  await setup.setFriend(friend, 40);
  setup.setMailbox(former.id, 1);
  const service = setup.start();
  const global = { peerId: null, query: 'private', cursor: null };
  const result = await service.search(global);
  assert.equal(result.status, 'ready');
  assert.deepEqual(result.items.find(item => item.peerId === friend.id), {
    peerId: friend.id, messageId: dated.messageId, sequence: null, direction: 'outgoing', sentAtMs: 500, text: dated.text,
  });
  assert.equal(result.items.filter(item => item.peerId === former.id).length, 1);
  assert.equal(readConversationTimeline.mock.callCount(), 2);
  const filters = { fromMs: 499, toMs: 501, linksOnly: false };
  assert.deepEqual((await service.search({ ...global, filters })).items.map(item => item.peerId), [friend.id]);
  assert.deepEqual((await service.search({ ...global, peerId: friend.id, filters: { ...filters, incomingOnly: true } })).items, []);
  assert.deepEqual(await service.search({ ...global, filters: { ...filters, incomingOnly: true } }), { status: 'invalid-request' });
  await setup.setFriend(friend, null);
  assert.deepEqual((await service.search({ ...global, filters })).items.map(item => item.peerId), [friend.id]);
  await setup.setFriend(friend, null, true);
  assert.deepEqual((await service.search({ ...global, filters })).items.map(item => item.peerId), [friend.id]);
  assert.deepEqual(await service.conversation({ peerId: friend.id }), { status: 'none' });
});

test('archive list resumes a bounded scan and includes outgoing-only peers without exposing status', async t => {
  const setup = fixture(t);
  const outgoingPeer = id('f');
  const legacyPeer = id('d');
  const tombstonedPeer = id('c');
  const privateRow = { messageId, text: 'Archived outgoing text', sequence: null, direction: 'outgoing', sentAtMs: 500 };
  const probes = [];
  const tx = {
    async listIncomingConversations({ cursor }) {
      const peers = cursor === null || legacyPeer < cursor ? [legacyPeer] : [];
      return { peers, nextCursor: null };
    },
    async listFriendsPairPeers(owner, before, limit) {
      assert.equal(owner, profileId);
      return [outgoingPeer, tombstonedPeer].filter(peer => !before || peer < before).slice(0, limit);
    },
    async scanArchivedOutgoing({ peerId, cursor }) {
      probes.push({ peerId, cursor });
      if (peerId === tombstonedPeer) return { found: false, nextCursor: null };
      return probes.length > 25 ? { found: true, nextCursor: null }
        : { found: false, nextCursor: (100 - probes.length).toString().padStart(16, '0') };
    },
    async readConversationTimeline({ peerId, cursor, localOnly }) {
      assert.equal(localOnly, true);
      if (peerId !== outgoingPeer) return null;
      return cursor === null ? { items: [privateRow], nextCursor: { phase: 'timeline', before: '0000000000000002' } }
        : { items: [], nextCursor: null };
    },
    async readIncomingHistory() { return { items: [item], nextCursor: null }; },
  };
  setup.store.transaction = async callback => callback(tx);
  const first = await setup.service.list({ cursor: null });
  assert.deepEqual(first, { status: 'ready', peers: [], outgoingHistory: true, nextCursor: first.nextCursor });
  assert.equal(probes.length, 25);
  assert.match(first.nextCursor, /^[a-f0-9]{32}$/);
  assert.deepEqual(await setup.service.read({ peerId: outgoingPeer, cursor: first.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual(await setup.service.list({ cursor: first.nextCursor }), {
    status: 'ready', peers: [outgoingPeer, legacyPeer], outgoingHistory: true, nextCursor: null,
  });
  assert.deepEqual(probes.slice(25), [{ peerId: outgoingPeer, cursor: '0000000000000075' }, { peerId: tombstonedPeer, cursor: null }]);
  const addressed = await setup.service.read({ peerId: outgoingPeer, cursor: null });
  assert.deepEqual(addressed, { status: 'ready', items: [privateRow], outgoingHistory: true, nextCursor: addressed.nextCursor });
  assert.deepEqual(await setup.service.read({ peerId: outgoingPeer, cursor: addressed.nextCursor }), {
    status: 'ready', items: [], outgoingHistory: true, nextCursor: null,
  });
  assert.deepEqual(await setup.service.read({ peerId: legacyPeer, cursor: null }), {
    status: 'ready', items: [item], outgoingHistory: true, nextCursor: null,
  });
});

test('confirmed history returns the scoped reply preview and omits storage-only fields', async t => {
  const original = id('8');
  const reply = { messageId: original, direction: 'outgoing', status: 'available', preview: 'Verified quote', attachment: true };
  const incoming = { messageId: id('9'), text: 'Reply text', sequence: null };
  const missing = { ...incoming, messageId: id('7') };
  const readConversationTimeline = t.mock.fn(async () => ({ items: [
    { ...incoming, replyTo: { ...reply, privateKey: 'storage only' } },
    { ...missing, replyTo: { ...reply, status: 'unavailable', preview: 'Deleted original', attachment: undefined } },
  ], nextCursor: null }));
  const setup = conversationFixture(t, undefined, undefined, { readConversationTimeline });
  const peer = setup.peer();
  await setup.setFriend(peer, 40);
  const history = await setup.start().conversation({ peerId: peer.id });
  assert.equal(history.status, 'ready');
  assert.deepEqual(history.items, [
    { ...incoming, replyTo: reply },
    { ...missing, replyTo: { messageId: original, direction: 'outgoing', status: 'unavailable' } },
  ]);
  assert.equal(readConversationTimeline.mock.callCount(), 1);
});

test('attachment history only projects bounded display metadata and the literal filename', async t => {
  const setup = fixture(t);
  const attachment = { name: '**literal**.bin', bytes: 0, mediaType: 'application/octet-stream', kind: 'file' };
  const row = { ...item, text: attachment.name };
  setup.store.readIncomingHistory = async () => ({ nextCursor: null, items: [{
    ...row, attachment: { ...attachment, key: 'storage-only', path: 'sealed source path', locator: 'internal locator' },
  }] });
  assert.deepEqual(await setup.service.read({ peerId, cursor: null }),
    { status: 'ready', nextCursor: null, items: [{ ...row, attachment }] });
  setup.store.readIncomingHistory = async () => ({ nextCursor: null, items: [{ ...row, text: 'incorrect text', attachment }] });
  assert.deepEqual(await setup.service.read({ peerId, cursor: null }), { status: 'unavailable' });
  await setup.service.close();
});

test('confirmed history projects only display fields from a protected gallery intent', async t => {
  const attachment = { name: 'first.png', bytes: 42, mediaType: 'image/png', kind: 'image' };
  const row = { messageId, direction: 'outgoing', sequence: null, text: attachment.name, sentAtMs: 200,
    deliveryStatus: 'queued', attachment };
  const setup = conversationFixture(t, undefined, async ({ messageId: requested }) => requested === messageId
    ? { messageId, deliveryStatus: 'device-delivered' } : null, {
    async readConversationTimeline() {
      return { nextCursor: null, items: [{ ...row, attachment: { ...attachment, manifest: 'private' } }] };
    },
  });
  const contact = setup.peer();
  await setup.setFriend(contact, 40);
  const groupId = id('8'), fileId = id('9');
  const caption = 'Grouped attachments';
  const group = fileEnvelope.readDMFileGallery({ groupId, index: 0, caption, captionDigest: fileEnvelope.dmFileCaptionDigest(caption),
    members: [{ messageId, manifestDigest: id('a') }, { messageId: id('b'), manifestDigest: id('c') }] });
  await setup.store.transaction(async tx => {
    await tx.putState('dm-outgoing-file-locator', `${profileId}.${contact.id}.${messageId}`, Buffer.from(fileId, 'hex'));
    await tx.putState('dm-outgoing-file-intent', `${profileId}.${fileId}`, Buffer.from(JSON.stringify({ deviceId: id('6'),
      originAuthorization: id('7'), peerId: contact.id, pairRevision: 1, messageId, sentAtMs: 200, attempts: [], group })));
  });
  const service = setup.start();
  const page = await service.conversation({ peerId: contact.id });
  assert.equal(page.status, 'ready');
  assert.deepEqual(page.items, [{ ...row, attachmentGroup: archiveAttachment.projectFriendsGalleryDescriptor(group), galleryDelivery: 'pending' }]);
  assert.equal(page.canSendGallery, undefined, 'stock history can display protected records without unlocking gallery composition');
  const key = `${profileId}.${groupId}`;
  await setup.store.transaction(tx => tx.putState('dm-outgoing-gallery-delivery', key, Buffer.of(2)));
  const refreshed = await service.conversation({ peerId: contact.id });
  assert.equal(refreshed.items[0].galleryDelivery, 'audience-changed');
  assert.deepEqual(await service.deliveryStatuses({ peerId: contact.id, token: refreshed.deliveryToken, messageIds: [messageId] }),
    { status: 'ready', items: [{ messageId, deliveryStatus: 'device-delivered', galleryDelivery: 'audience-changed' }] });
});

function attachmentExportFixture(t, { pick, prepare, exportFile, previewFile, archived = false } = {}) {
  let shown = true;
  let documentCurrent = true;
  let currentProfile = profileId;
  let writers = 0;
  let record = { address: { senderProfileId: peerId, recipientProfileId: profileId },
    manifest: { file: { originalName: '**literal**.bin' }, key: 'synthetic manifest key' } };
  let outgoingRecord = { manifest: { file: { originalName: 'outgoing.png' }, key: 'outgoing manifest key' } };
  let archivedSealed = 'AQID';
  let nowMs = 100;
  const stores = [];
  let actions;
  const reads = [];
  const outgoingReads = [];
  const save = t.mock.fn(async options => {
    assert.equal(writers, 0, 'bulk file verification must remain outside the protected writer');
    await prepare?.(actions);
    if (exportFile) return exportFile(options, actions);
    return options.withCurrent(async () => {
      assert.equal(writers, 1);
      assert.equal(options.requireCurrent(), true);
      assert.equal(options.signal.aborted, false);
      return true;
    });
  });
  const picker = t.mock.fn(async name => {
    assert.equal(name, record.manifest.file.originalName);
    assert.equal(writers, 0, 'the native chooser must not hold a writer');
    return pick ? pick(actions) : 'explicit user destination';
  });
  const preview = previewFile && t.mock.fn(async options => {
    assert.equal(writers, 0, 'preview verification must remain outside the protected writer');
    return previewFile(options, actions);
  });
  const service = createFriendsHistoryService({
    readIdentity: async () => ({ profileId: currentProfile }),
    openStore: async scope => {
      const store = {
        scope, closed: false,
        async transaction(work) {
          assert.equal(store.closed, false);
          writers++;
          try {
            return await work({ store, ...(archived && { readImportedFriendsHistoryAttachment(selection) {
              assert.equal(writers, 1);
              return selection.profileId === scope && scope === profileId && selection.peerId === peerId &&
                selection.messageId === messageId && selection.direction === 'incoming'
                ? { manifest: record.manifest, sealed: archivedSealed } : null;
            } }) });
          } finally { writers--; }
        },
        async close() {
          assert.equal(writers, 0, 'the fixture closes an idle writer');
          store.closed = true;
        },
      };
      stores.push(store);
      return store;
    },
    mayRead: () => shown,
    now: () => nowMs,
    attachmentFiles: {
      directory: scope => 'profile media directory: ' + scope,
      read: async (tx, scope) => {
        assert.equal(writers, 1);
        assert.equal(tx.store.scope, scope.profileId);
        reads.push(scope);
        return !archived && scope.profileId === profileId && scope.peerId === peerId && scope.messageId === messageId ? record : null;
      },
      readOutgoing: async (tx, scope) => {
        assert.equal(writers, 1);
        assert.equal(tx.store.scope, scope.profileId);
        outgoingReads.push(scope);
        return scope.profileId === profileId && scope.peerId === peerId && scope.messageId === messageId && scope.nowMs < 200 ? outgoingRecord : null;
      },
      pick: picker, save, preview,
    },
  });
  actions = {
    blur: async () => { shown = false; await service.invalidate(); },
    focus: () => { shown = true; },
    rotateDocument: () => { documentCurrent = false; },
    rotateProfile: () => { currentProfile = otherProfileId; },
    changeFile: () => { record = { ...record, manifest: { ...record.manifest, key: 'different manifest key' } }; },
    changeArchivedFile: () => { archivedSealed = 'BAUG'; },
    deleteFile: () => { record = null; },
    changeOutgoingFile: () => { outgoingRecord = { manifest: { ...outgoingRecord.manifest, key: 'replaced outgoing key' } }; },
    expireOutgoingFile: () => { nowMs = 200; },
  };
  t.after(() => service.close());
  return { save, picker, preview, stores, reads, outgoingReads,
    saveAttachment: (input = { peerId, messageId }) => service.saveAttachment(input, () => documentCurrent),
    previewAttachment: (input = { peerId, messageId }) => service.previewAttachment(input, () => documentCurrent) };
}

test('native Save As tolerates only modal foreground turnover and opens a fresh profile lease', async t => {
  const setup = attachmentExportFixture(t, {
    async pick(actions) {
      await actions.blur();
      actions.focus();
      return 'explicit user destination';
    },
  });
  assert.deepEqual(await setup.saveAttachment(), { status: 'saved' });
  assert.equal(setup.picker.mock.callCount(), 1);
  assert.deepEqual(setup.stores.map(store => [store.scope, store.closed]), [[profileId, true], [profileId, false]]);
  assert.deepEqual(setup.reads, Array.from({ length: 3 }, () => ({ profileId, peerId, messageId })));
  const [handoff] = setup.save.mock.calls[0].arguments;
  assert.equal(handoff.destination, 'explicit user destination');
  assert.equal(handoff.directory, 'profile media directory: ' + profileId);
});

test('archived Save As uses the exact protected sealed row and clears its owned copy', async t => {
  const saved = attachmentExportFixture(t, { archived: true, exportFile: options => options.withCurrent(async () => {
    assert.equal(options.address, undefined);
    assert.deepEqual(options.sealed, Buffer.of(1, 2, 3));
    return true;
  }) });
  assert.deepEqual(await saved.saveAttachment(), { status: 'saved' });
  assert.deepEqual(saved.save.mock.calls[0].arguments[0].sealed, Buffer.alloc(3));
  const changed = attachmentExportFixture(t, { archived: true, prepare: actions => actions.changeArchivedFile() });
  assert.deepEqual(await changed.saveAttachment(), { status: 'none' });
  assert.deepEqual(changed.save.mock.calls[0].arguments[0].sealed, Buffer.alloc(3));
});

test('attachment export fails closed on invalid input, cancel, profile or record turnover', async t => {
  const unrelated = attachmentExportFixture(t);
  assert.deepEqual(await unrelated.saveAttachment({ peerId: otherPeerId, messageId }), { status: 'none' });
  assert.deepEqual(await unrelated.saveAttachment({ peerId, messageId, destination: 'renderer path' }), { status: 'unavailable' });
  assert.equal(unrelated.picker.mock.callCount(), 0);
  for (const [status, transition] of [
    ['cancelled', () => null],
    ['none', actions => { actions.deleteFile(); }],
    ['locked', actions => { actions.rotateProfile(); }],
    ['locked', actions => { actions.rotateDocument(); }],
  ]) {
    const setup = attachmentExportFixture(t, {
      async pick(actions) {
        await actions.blur();
        const result = transition(actions);
        actions.focus();
        return result === null ? null : 'chosen destination';
      },
    });
    assert.deepEqual(await setup.saveAttachment(), { status });
    assert.equal(setup.save.mock.callCount(), 0);
    assert.ok(setup.stores.every(store => store.scope === profileId));
  }
});

test('attachment output rechecks exact stored manifest and foreground inside the writer', async t => {
  let writes = 0;
  for (const [status, transition] of [
    ['none', actions => actions.changeFile()],
    ['none', actions => actions.deleteFile()],
    ['locked', async actions => { await actions.blur(); actions.focus(); }],
    ['locked', actions => actions.rotateDocument()],
    ['locked', actions => actions.rotateProfile()],
  ]) {
    const setup = attachmentExportFixture(t, { prepare: transition, exportFile: options =>
      options.withCurrent(async () => { writes++; return true; }) });
    assert.deepEqual(await setup.saveAttachment(), { status });
    assert.equal(setup.save.mock.callCount(), 1, 'only the final writer handoff blocks this race');
  }
  assert.equal(writes, 0);
});

test('preview verifies the incoming record again and exposes only media type and bytes from one authorized transfer',
  { timeout: 5000 }, async t => {
    const started = Promise.withResolvers();
    const finish = Promise.withResolvers();
    t.after(() => finish.resolve());
    const bytes = Uint8Array.of(7, 8, 9).buffer;
    const setup = attachmentExportFixture(t, { async previewFile(options) {
      assert.equal(options.address.senderProfileId, peerId);
      assert.equal(options.address.recipientProfileId, profileId);
      assert.equal(options.directory, 'profile media directory: ' + profileId);
      assert.equal(options.requireCurrent(), true);
      assert.equal(options.signal.aborted, false);
      started.resolve();
      await finish.promise;
      return { bytes, mediaType: 'image/png', path: 'internal file path' };
    } });
    assert.deepEqual(await setup.previewAttachment({ peerId: otherPeerId, messageId }), { status: 'none' });
    assert.deepEqual(await setup.previewAttachment({ peerId, messageId, path: 'injected source' }), { status: 'unavailable' });
    assert.equal(setup.preview.mock.callCount(), 0);
    const pending = setup.previewAttachment();
    await started.promise;
    assert.deepEqual(await setup.previewAttachment(), { status: 'unavailable' });
    finish.resolve();
    assert.deepEqual(await pending, { status: 'ready', bytes, mediaType: 'image/png' });
    assert.deepEqual(setup.reads.slice(-2), [{ profileId, peerId, messageId }, { profileId, peerId, messageId }]);
    assert.equal(setup.picker.mock.callCount(), 0);
    assert.equal(setup.save.mock.callCount(), 0);
  });

test('preview clears discarded bytes on lock, profile, document, attachment or media changes', async t => {
  for (const [status, mediaType, transition] of [
    ['locked', 'image/png', actions => actions.blur()],
    ['locked', 'image/png', actions => actions.rotateProfile()],
    ['locked', 'image/png', actions => actions.rotateDocument()],
    ['none', 'image/png', actions => actions.deleteFile()],
    ['none', 'image/png', actions => actions.changeFile()],
    ['unavailable', 'image/gif', () => {}],
  ]) {
    const bytes = Uint8Array.of(7, 8, 9).buffer;
    const setup = attachmentExportFixture(t, { async previewFile(_options, actions) {
      await transition(actions);
      return { bytes, mediaType };
    } });
    assert.deepEqual(await setup.previewAttachment(), { status });
    assert.deepEqual([...new Uint8Array(bytes)], [0, 0, 0]);
    assert.equal(setup.picker.mock.callCount(), 0);
  }
});

test('preview keeps same-ID outgoing and incoming files separate before and after decryption', async t => {
  const target = { peerId, messageId };
  const outgoing = { ...target, direction: 'outgoing' };
  const scope = { profileId, ...target };
  const readOutgoing = { ...scope, nowMs: 100 };
  const incomingBytes = Uint8Array.of(11).buffer;
  const outgoingBytes = Uint8Array.of(12).buffer;
  const setup = attachmentExportFixture(t, { async previewFile(options, actions) {
    if (!options.direction) {
      assert.equal(options.manifest.key, 'synthetic manifest key');
      assert.equal(options.address.senderProfileId, peerId);
      return { bytes: incomingBytes, mediaType: 'image/png' };
    }
    assert.equal(options.direction, 'outgoing');
    assert.equal(options.manifest.key, 'outgoing manifest key');
    assert.equal(options.address, undefined);
    actions.deleteFile();
    return { bytes: outgoingBytes, mediaType: 'image/png' };
  } });
  for (const invalid of [{ ...outgoing, address: {} }, { ...target, direction: 'incoming' }, { ...target, direction: undefined }]) {
    assert.deepEqual(await setup.previewAttachment(invalid), { status: 'unavailable' });
  }
  assert.deepEqual(await setup.saveAttachment(outgoing), { status: 'unavailable' });
  assert.deepEqual(await setup.previewAttachment(target), { status: 'ready', bytes: incomingBytes, mediaType: 'image/png' });
  assert.deepEqual(await setup.previewAttachment(outgoing), { status: 'ready', bytes: outgoingBytes, mediaType: 'image/png' });
  assert.deepEqual(setup.reads, [scope, scope]);
  assert.deepEqual(setup.outgoingReads, [readOutgoing, readOutgoing]);
  assert.deepEqual(await setup.previewAttachment(target), { status: 'none' });
  assert.deepEqual(await setup.previewAttachment({ ...outgoing, peerId: otherPeerId }), { status: 'none' });
  assert.equal(setup.preview.mock.callCount(), 2);
});

test('outgoing preview rechecks its selected record and expiry before returning bytes', async t => {
  for (const transition of ['changeOutgoingFile', 'expireOutgoingFile']) {
    const bytes = Uint8Array.of(23).buffer;
    const setup = attachmentExportFixture(t, { async previewFile(_options, actions) {
      actions[transition]();
      return { bytes, mediaType: 'image/png' };
    } });
    assert.deepEqual(await setup.previewAttachment({ peerId, messageId, direction: 'outgoing' }), { status: 'none' });
    assert.deepEqual([...new Uint8Array(bytes)], [0]);
    assert.deepEqual(setup.reads, []);
    assert.deepEqual(setup.outgoingReads.map(read => read.nowMs), [100, transition === 'expireOutgoingFile' ? 200 : 100]);
  }
});

test('automatic thumbnails yield to manual preview and stay in the current friendship', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 40);
  const target = { peerId: contact.id, messageId };
  const automatic = { ...target, thumbnail: true };
  const firstBytes = Uint8Array.of(1).buffer;
  const secondBytes = Uint8Array.of(2).buffer;
  const original = { mediaType: 'image/jpeg', bytes: Uint8Array.of(3).buffer };
  const entered = Promise.withResolvers();
  const resume = Promise.withResolvers();
  let requests = 0;
  const thumbnail = t.mock.fn(async ({ signal, requireCurrent }) => {
    assert.equal(requireCurrent(), true);
    if (++requests === 1) {
      entered.resolve(signal);
      await resume.promise;
      return { mediaType: 'image/png', bytes: firstBytes };
    }
    await setup.setFriend(contact, null);
    await setup.setFriend(contact, 60);
    return { mediaType: 'image/png', bytes: secondBytes };
  });
  const service = setup.start(undefined, {
    directory: () => 'protected media',
    read: async () => ({ address: target, manifest: { file: { kind: 'image' } } }),
    preview: async () => original, thumbnail,
  });
  assert.equal((await service.conversation({ peerId: contact.id })).status, 'ready');
  const result = service.previewAttachment(automatic, () => true);
  const signal = await entered.promise;
  assert.deepEqual(await service.previewAttachment(automatic, () => true), { status: 'unavailable' });
  assert.deepEqual(await service.previewAttachment(target, () => true), { status: 'ready', ...original });
  assert.equal(signal.aborted, true);
  resume.resolve();
  assert.deepEqual(await result, { status: 'unavailable' });
  assert.deepEqual([...new Uint8Array(firstBytes)], [0]);
  assert.deepEqual(await service.previewAttachment(automatic, () => true), { status: 'none' });
  assert.deepEqual([...new Uint8Array(secondBytes)], [0]);
  await setup.setFriend(contact, null, true);
  assert.deepEqual(await service.previewAttachment(automatic, () => true), { status: 'none' });
  assert.equal(thumbnail.mock.callCount(), 2);
});

test('imported preview-only card serves its verified JPEG without reading the original', async t => {
  const setup = conversationFixture(t, undefined, undefined, {
    async readImportedFriendsHistoryPreview() {
      return { preview: { mediaType: 'image/jpeg', width: 8, height: 6, byteLength: jpeg.length,
        digest: createHash('sha256').update(jpeg).digest('hex'), originalEnvelopeDigest: id('a'),
        bytes: jpeg.toString('base64') } };
    },
  });
  const contact = setup.peer();
  await setup.setFriend(contact, 40);
  let originalReads = 0;
  const service = setup.start(undefined, {
    directory: () => 'protected media',
    async read() { originalReads++; return null; },
    async thumbnail() { assert.fail('an imported JPEG must not download or decode the original'); },
    async preview() { assert.fail('an imported JPEG must not preview the original'); },
  });
  assert.equal((await service.conversation({ peerId: contact.id })).status, 'ready');
  const result = await service.previewAttachment({ peerId: contact.id, messageId, thumbnail: true }, () => true);
  assert.equal(result.status, 'ready');
  assert.equal(result.mediaType, 'image/jpeg');
  assert.deepEqual(Buffer.from(result.bytes), jpeg);
  assert.equal(originalReads, 2, 'both guarded reads may observe absence without fetching bytes');
  await setup.setFriend(contact, null, true);
  assert.deepEqual(await service.previewAttachment({ peerId: contact.id, messageId, thumbnail: true }, () => true),
    { status: 'none' });
});

test('switching conversations aborts automatic decoding and discards a late poster', async t => {
  const setup = conversationFixture(t);
  const first = setup.peer();
  const next = setup.peer();
  await setup.setFriend(first, 40);
  await setup.setFriend(next, 40);
  const input = { peerId: first.id, messageId, thumbnail: true };
  const entered = Promise.withResolvers();
  const resume = Promise.withResolvers();
  const bytes = Uint8Array.of(7).buffer;
  const thumbnail = t.mock.fn(async ({ signal, requireCurrent }) => {
    entered.resolve({ signal, requireCurrent });
    await resume.promise;
    return { mediaType: 'image/png', bytes };
  });
  const service = setup.start(undefined, {
    directory: () => 'protected media',
    read: async () => ({ address: input, manifest: { file: { kind: 'video' } } }),
    thumbnail,
  });
  assert.deepEqual(await service.previewAttachment(input, () => true), { status: 'none' });
  assert.equal((await service.conversation({ peerId: first.id })).status, 'ready');
  const pending = service.previewAttachment(input, () => true);
  const scope = await entered.promise;
  assert.equal(scope.requireCurrent(), true);
  assert.equal((await service.conversation({ peerId: next.id })).status, 'ready');
  assert.equal(scope.signal.aborted, true);
  assert.equal(scope.requireCurrent(), false);
  resume.resolve();
  assert.deepEqual(await pending, { status: 'locked' });
  assert.deepEqual([...new Uint8Array(bytes)], [0]);
  assert.deepEqual(await service.previewAttachment(input, () => true), { status: 'none' });
  assert.equal(thumbnail.mock.callCount(), 1);
});

test('an attachment token queues the native file after modal refocus without touching draft or text authority', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 40);
  const authorizeLocal = t.mock.fn(async options => {
    assert.equal(options.profileId, profileId);
    assert.equal(options.peerId, contact.id);
    assert.equal(options.requireCurrent(), true);
    return { deviceId: id('8'), originAuthorization: id('f'), requireCurrent: () => true };
  });
  const queued = t.mock.fn(async options => {
    assert.equal(options.profileId, profileId);
    assert.equal(options.peerId, contact.id);
    assert.equal(options.expectedPairRevision, 1);
    assert.equal(options.deviceId, id('8'));
    assert.equal(options.originAuthorization, id('f'));
    assert.equal(options.directory, 'media for ' + profileId);
    assert.equal(options.sourcePath, 'native file selection');
    assert.equal(options.signal.aborted, false);
    assert.equal(options.requireCurrent(), true);
    return options.storage.transaction(async () => ({ status: 'queued', messageId: id('b') }));
  });
  const stage = t.mock.fn(async () => assert.fail('file queue must not stage a text message'));
  let resumed;
  const pick = t.mock.fn(async () => {
    setup.setForeground(false);
    await service.invalidate();
    setup.setForeground(true);
    resumed = await service.conversation({ peerId: contact.id });
    return 'native file selection';
  });
  const service = setup.start({ stage, fileOutbox: { authorizeLocal } },
    { directory: scope => 'media for ' + scope, pickSource: pick, queue: queued });
  const open = await service.conversation({ peerId: contact.id });
  assert.match(open.attachmentToken, /^[a-f0-9]{32}$/);
  assert.notEqual(open.attachmentToken, open.draftToken);
  assert.notEqual(open.attachmentToken, open.sendToken);
  assert.deepEqual(await service.saveConversationDraft({ peerId: contact.id, text: 'keep this draft', token: open.draftToken }),
    { status: 'saved' });
  assert.deepEqual(await service.queueAttachment({ peerId: contact.id, token: open.sendToken }, () => true),
    { status: 'unavailable' });
  assert.deepEqual(await service.queueAttachment({ peerId: contact.id, token: open.attachmentToken }, () => true),
    { status: 'queued' });
  assert.equal(resumed.draft, 'keep this draft');
  assert.notEqual(resumed.attachmentToken, open.attachmentToken);
  assert.equal(typeof resumed.sendToken, 'string');
  assert.deepEqual(await service.queueAttachment({ peerId: contact.id, token: open.attachmentToken }, () => true),
    { status: 'unavailable' });
  assert.equal(pick.mock.callCount(), 1);
  assert.equal(authorizeLocal.mock.callCount(), 1);
  assert.equal(queued.mock.callCount(), 1);
  assert.equal(stage.mock.callCount(), 0);
});


test('persistent gallery survives picker lease and conversation changes, then consumes only a committed send', async t => {
  const directory = await mkdtemp(path.join(tmpdir(), 'pawtalk-gallery-draft-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 40);
  const files = ['first.png', 'second.png'].map(file => path.join(directory, file));
  const media = path.join(directory, 'media');
  const bytes = Buffer.from('synthetic exact selection');
  let resumed;
  let failCommit = true;
  const draft = gallery.createFriendsGalleryDraft({
    async pickSources() {
      setup.setForeground(false);
      await service.invalidate({ preserveGallery: true });
      setup.setForeground(true);
      resumed = await service.conversation({ peerId: contact.id });
      return files;
    },
    async openSelectedFile(file, check) {
      check();
      return { originalName: path.basename(file), kind: 'image', mediaType: 'image/png', plaintextBytes: bytes.length,
        source: { stat: async () => ({ size: bytes.length, isFile: () => true }),
          read: async (target, offset, length, position) =>
            ({ bytesRead: bytes.copy(target, offset, position, position + length) }) },
        verify: async () => {}, close: async () => {} };
    },
  });
  const queued = t.mock.fn(async input => {
    assert.equal(input.selections.length, 2);
    for (const { source } of input.selections) {
      const buffer = Buffer.alloc(bytes.length);
      assert.equal((await source.read(buffer, 0, buffer.length, 0)).bytesRead, bytes.length);
      assert.deepEqual(buffer, bytes);
      assert.equal((await source.stat()).size, bytes.length);
    }
    return input.storage.transaction(async tx => {
      await input.consumeGalleryDraft(tx);
      if (failCommit) throw Error('test queues no packets before protected commit');
      return { status: 'queued' };
    });
  });
  const authorizeLocal = t.mock.fn(async () => ({ deviceId: id('8'), originAuthorization: id('f'), requireCurrent: () => true }));
  const service = setup.start({ fileOutbox: { authorizeLocal } }, {
    pickSource: () => assert.fail('gallery must use one native multi-selection'),
    queue: () => assert.fail('gallery must not dispatch independent files'),
    queueGallery: queued, galleryDraft: draft, persistGalleryDraft: true, directory: () => media,
  });
  const open = await service.conversation({ peerId: contact.id });
  const document = { document: {}, window: {}, confirm: () => true };
  const initial = { peerId: contact.id, token: open.attachmentToken };
  const selected = await service.galleryAction('select', initial, document);
  assert.equal(selected.status, 'selected');
  assert.equal(queued.mock.callCount(), 0);
  assert.equal(authorizeLocal.mock.callCount(), 0);
  assert.notEqual(open.attachmentToken, resumed.attachmentToken);
  const active = { ...initial, token: resumed.attachmentToken };
  assert.deepEqual(await service.galleryAction('get', initial, document), { status: 'unavailable' });
  assert.deepEqual(await service.galleryAction('close', active, document), { status: 'cancelled' });
  const reopened = await service.conversation({ peerId: contact.id });
  const audience = { ...initial, token: reopened.attachmentToken };
  const reopenedDocument = { ...document, document: {} };
  assert.deepEqual(await service.galleryAction('get', audience, reopenedDocument), selected);
  const request = { ...audience, draftToken: selected.token, caption: '' };
  assert.deepEqual(await service.galleryAction('send', request, reopenedDocument), { status: 'unavailable' });
  assert.deepEqual(await service.galleryAction('get', audience, reopenedDocument), selected);
  failCommit = false;
  assert.deepEqual(await service.galleryAction('send', request, reopenedDocument), { status: 'queued' });
  assert.deepEqual(await service.galleryAction('get', audience, reopenedDocument), { status: 'none' });
  assert.deepEqual(await service.galleryAction('send', request, reopenedDocument), { status: 'unavailable' });
  assert.equal(queued.mock.callCount(), 2);
  assert.deepEqual(await readdir(media + '.drafts'), []);
});

test('protected gallery selection rehydrates after the native picker blurs and rejects old audience or document tokens', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer(), other = setup.peer();
  await setup.setFriend(contact, 40);
  await setup.setFriend(other, 50);
  const selectedPaths = ['first.png', 'second.webp', 'third.mp4'].map(file => path.resolve(file));
  const sources = new Map();
  const closed = [];
  let resumed;
  const draft = gallery.createFriendsGalleryDraft({
    async pickSources() {
      setup.setForeground(false);
      await service.invalidate({ preserveGallery: true });
      setup.setForeground(true);
      resumed = await service.conversation({ peerId: contact.id });
      assert.deepEqual(await service.galleryAction('get', { peerId: contact.id, token: resumed.attachmentToken }, document), { status: 'busy' });
      return selectedPaths;
    },
    async openSelectedFile(file, check) {
      check();
      const name = path.basename(file);
      const mediaType = name.endsWith('.png') ? 'image/png' : name.endsWith('.webp') ? 'image/webp' : 'video/mp4';
      const selected = { originalName: name, plaintextBytes: 120, mediaType, kind: mediaType.split('/')[0],
        source: { stat() {}, read() {} }, verify: t.mock.fn(), close() { closed.push(name); } };
      sources.set(name, selected);
      return selected;
    },
  });
  const document = { document: {}, window: {}, confirm: () => true };
  const authorizeLocal = t.mock.fn(async input => {
    assert.equal(input.peerId, contact.id);
    assert.equal(input.expectedPairRevision, 1);
    assert.ok(input.requireCurrent());
    return { deviceId: id('8'), originAuthorization: id('f'), requireCurrent: () => true };
  });
  const queued = t.mock.fn(async input => {
    assert.deepEqual(input.selections, [sources.get('first.png'), sources.get('third.mp4')]);
    assert.equal(input.caption, 'Protected caption');
    assert.equal(input.consumeDraftFriendSinceMs, 40);
    assert.equal(input.originAuthorization, id('f'));
    assert.ok(input.requireCurrent());
    assert.equal(input.signal.aborted, false);
    return input.storage.transaction(async () => ({ status: 'queued', groupId: id('4'), messageIds: [id('5'), id('6')] }));
  });
  const changed = t.mock.fn();
  const service = setup.start({ fileOutbox: { authorizeLocal } }, {
    pickSource: () => assert.fail('gallery must use one native multi-selection'),
    queue: () => assert.fail('gallery must not dispatch independent files'),
    queueGallery: queued, galleryDraft: draft, directory: scope => 'media for ' + scope,
  }, changed);
  const open = await service.conversation({ peerId: contact.id });
  assert.equal(open.canSendGallery, true);
  const selected = await service.galleryAction('select', { peerId: contact.id, token: open.attachmentToken }, document);
  assert.notEqual(open.attachmentToken, resumed.attachmentToken);
  const current = { peerId: contact.id, token: resumed.attachmentToken };
  assert.equal(selected.status, 'selected');
  assert.deepEqual(selected.attachments.map(({ name, mediaType }) => [name, mediaType]), [
    ['first.png', 'image/png'], ['second.webp', 'image/webp'], ['third.mp4', 'video/mp4'],
  ]);
  assert.deepEqual(await service.galleryAction('get', current, document), selected);
  assert.deepEqual(await service.galleryAction('get', current, { ...document, document: {} }), { status: 'none' });
  assert.deepEqual(await service.galleryAction('get', { ...current, token: open.attachmentToken }, document), { status: 'unavailable' });

  const trimmed = await service.galleryAction('remove', { ...current, draftToken: selected.token,
    attachmentId: selected.attachments[1].attachmentId }, document);
  assert.equal(trimmed.status, 'selected');
  assert.notEqual(trimmed.token, selected.token);
  assert.deepEqual(closed, ['second.webp']);
  assert.deepEqual(await service.galleryAction('send', { ...current, draftToken: selected.token, caption: 'old' }, document),
    { status: 'unavailable' });
  assert.deepEqual(await service.galleryAction('send', { ...current, draftToken: trimmed.token, caption: 'Protected caption' }, document),
    { status: 'queued' });
  assert.deepEqual(await service.galleryAction('get', current, document), { status: 'none' });
  assert.equal(queued.mock.callCount(), 1);
  assert.equal(authorizeLocal.mock.callCount(), 1);
  assert.ok(changed.mock.callCount() >= 2);

  const second = await service.galleryAction('select', current, document);
  const previous = { peerId: contact.id, token: resumed.attachmentToken };
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  let committedQueue = false;
  queued.mock.mockImplementationOnce(async input => {
    const result = await input.storage.transaction(async () => {
      entered.resolve();
      await release.promise;
      return { status: 'queued' };
    });
    committedQueue = true;
    return result;
  });
  const sending = service.galleryAction('send', { ...previous, draftToken: second.token, caption: '' }, document);
  await entered.promise;
  const refreshed = await service.conversation({ peerId: contact.id });
  const newer = { peerId: contact.id, token: refreshed.attachmentToken };
  assert.notEqual(newer.token, previous.token);
  release.resolve();
  assert.deepEqual(await sending, { status: 'locked' });
  assert.equal(committedQueue, false);
  assert.deepEqual(await service.galleryAction('close', previous, document), { status: 'unavailable' });
  assert.deepEqual(await service.galleryAction('close', newer, { ...document, document: {} }), { status: 'unavailable' });
  assert.deepEqual(await service.galleryAction('get', newer, document), second);
  assert.deepEqual(await service.galleryAction('close', newer, document), { status: 'cancelled' });
  assert.deepEqual(await service.galleryAction('get', newer, document), { status: 'unavailable' });
  assert.equal(closed.length, 6, 'closing the exact gallery audience closes only its handles');

  const reopened = await service.conversation({ peerId: contact.id });
  await service.galleryAction('select', { peerId: contact.id, token: reopened.attachmentToken }, document);
  await service.conversation({ peerId: other.id });
  assert.deepEqual(await service.galleryAction('get', current, document), { status: 'unavailable' });
  assert.equal(closed.length, 9, 'switching conversations closes all selected handles');
});

test('pasted review survives a same-conversation refresh and sends one file without consuming the text draft', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 40);
  const draft = gallery.createFriendsGalleryDraft({
    pickSources: () => assert.fail('pasting must not use a file chooser'),
    openSelectedFile: () => assert.fail('pasting must not open paths'),
  });
  let live = true;
  const document = { document: {}, window: {}, confirm: () => live };
  const queueSelected = t.mock.fn(async input => {
    assert.equal(input.selections.length, 1);
    assert.equal(input.selections[0].originalName, 'text.txt');
    assert.equal(input.consumeDraftFriendSinceMs, undefined);
    return input.storage.transaction(async () => ({ status: 'queued' }));
  });
  const service = setup.start({ fileOutbox: { authorizeLocal: async () => ({
    deviceId: id('8'), originAuthorization: id('f'), requireCurrent: () => true,
  }) } }, {
    pickSource: () => assert.fail('pasting must not open a picker'),
    queue: () => assert.fail('use the staged handle'),
    queueGallery: () => assert.fail('a single attachment is not a gallery'),
    queueSelected, galleryDraft: draft, directory: id => 'media for ' + id,
  });
  const open = await service.conversation({ peerId: contact.id });
  const caption = 'Text stays as a draft';
  assert.deepEqual(await service.saveConversationDraft({ peerId: contact.id, token: open.draftToken, text: caption }), { status: 'saved' });
  const audience = { peerId: contact.id, token: open.attachmentToken };
  const files = [{ name: 'text.txt', bytes: Uint8Array.of(1, 2, 3) }];
  const staged = await service.galleryAction('paste', { ...audience, files }, document);
  assert.equal(staged.single, true);
  assert.equal(queueSelected.mock.callCount(), 0);
  const reopened = await service.conversation({ peerId: contact.id });
  const next = { ...audience, token: reopened.attachmentToken };
  assert.notEqual(next.token, audience.token);
  assert.deepEqual(await service.galleryAction('get', next, document), staged);
  const send = { ...next, draftToken: staged.token, caption: '' };
  assert.deepEqual(await service.galleryAction('send', { ...send, token: audience.token }, document), { status: 'unavailable' });
  assert.deepEqual(await service.galleryAction('send', send, { ...document, document: {} }), { status: 'unavailable' });
  assert.deepEqual(await service.galleryAction('send', { ...send, caption }, document), { status: 'unavailable' });
  live = false;
  assert.deepEqual(await service.galleryAction('send', send, document), { status: 'locked' });
  live = true;
  assert.deepEqual(await service.galleryAction('send', send, document), { status: 'queued' });
  assert.equal(queueSelected.mock.callCount(), 1);
  assert.equal((await service.conversation({ peerId: contact.id })).draft, caption);
});

test('one saved active Friends draft can prepare a literal link quote and editing cancels its pending result', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  const nextContact = setup.peer();
  await setup.setFriend(contact, 40);
  await setup.setFriend(nextContact, 50);
  const href = 'https://preview-fixture.pawtalk.com/article';
  const entered = Promise.withResolvers();
  const pending = Promise.withResolvers();
  let fetches = 0;
  const fetchLinkPreview = t.mock.fn(async (url, { explicit, signal }) => {
    assert.equal(url, href);
    assert.equal(explicit, true);
    if (++fetches > 1) {
      entered.resolve(signal);
      return pending.promise;
    }
    return { href, title: '<title> [literal]' };
  });
  const service = setup.start(undefined, undefined, undefined, undefined, undefined, fetchLinkPreview);
  const view = await service.conversation({ peerId: contact.id });
  const draft = { peerId: contact.id, token: view.draftToken, text: 'Read https://other-preview-fixture.pawtalk.com/page or ' + href };
  const request = { ...draft, href };
  assert.deepEqual(await service.prepareLinkPreview(request, () => true), { status: 'unavailable' });
  assert.equal(fetchLinkPreview.mock.callCount(), 0, 'the URL must be in the actual saved draft');
  assert.deepEqual(await service.saveConversationDraft(draft), { status: 'saved' });
  assert.deepEqual(await service.prepareLinkPreview({ ...request, href: 'https://other.test/' }, () => true), { status: 'unavailable' });
  assert.deepEqual(await service.prepareLinkPreview(request, () => true), {
    status: 'ready', text: draft.text + '\n\n> [<title> ［literal］ — preview-fixture.pawtalk.com](' + href + ')',
  });

  const waiting = service.prepareLinkPreview(request, () => true);
  const signal = await entered.promise;
  assert.deepEqual(await service.saveConversationDraft({ ...draft, text: 'Keep my changes' }), { status: 'saved' });
  assert.equal(signal.aborted, true);
  pending.resolve({ href, title: 'stale' });
  assert.deepEqual(await waiting, { status: 'locked' });
  await service.conversation({ peerId: nextContact.id });
  assert.deepEqual(await service.prepareLinkPreview(request, () => true), { status: 'unavailable' });
  assert.equal((await service.conversation({ peerId: contact.id })).draft, 'Keep my changes');
  assert.equal(fetchLinkPreview.mock.callCount(), 2);
});

test('voice queue uses the exact foreground attachment lease and keeps text drafts', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  const other = setup.peer();
  await setup.setFriend(contact, 40);
  await setup.setFriend(other, 50);
  let live = true;
  const queueVoice = t.mock.fn(async options => {
    assert.equal(options.peerId, contact.id);
    assert.equal(options.requireCurrent(), true);
    assert.equal(options.sourcePath, undefined);
    assert.deepEqual(options.voice, { mediaType: 'audio/webm', bytes: Uint8Array.of(9) });
    return options.storage.transaction(() => ({ status: 'queued', messageId: id('b') }));
  });
  const service = setup.start({ fileOutbox: { authorizeLocal: async () => ({
    deviceId: id('8'), originAuthorization: id('f'), requireCurrent: () => true,
  }) } }, {
    directory: () => 'media',
    pickSource: async () => assert.fail('Voice recording must not open a file picker'),
    queue: async () => assert.fail('Voice recording must not enter the path-based queue'),
    queueVoice,
  });
  const open = await service.conversation({ peerId: contact.id });
  assert.deepEqual(await service.saveConversationDraft({ peerId: contact.id, token: open.draftToken, text: 'keep draft' }),
    { status: 'saved' });
  const input = { peerId: contact.id, token: open.attachmentToken, mediaType: 'audio/webm', bytes: Uint8Array.of(9) };
  assert.deepEqual(await service.queueVoiceAttachment(input, () => live), { status: 'queued' });
  const reopened = await service.conversation({ peerId: contact.id });
  assert.equal(reopened.draft, 'keep draft');
  assert.deepEqual(await service.queueVoiceAttachment(input, () => live), { status: 'unavailable' });
  live = false;
  assert.deepEqual(await service.queueVoiceAttachment({ ...input, token: reopened.attachmentToken }, () => live),
    { status: 'locked' });
  await service.conversation({ peerId: other.id });
  assert.equal(queueVoice.mock.callCount(), 1);
});

test('attachment selection fails closed after a profile, document, audience or pair change', async t => {
  for (const [scenario, status, picked] of [
    ['cancelled', 'cancelled', true], ['profile', 'locked', true], ['document', 'locked', true], ['other conversation', 'locked', true],
    ['relationship', 'none', true], ['before chooser blocked', 'none', false],
  ]) {
    const setup = conversationFixture(t);
    const contact = setup.peer();
    const other = setup.peer();
    await setup.setFriend(contact, 40);
    await setup.setFriend(other, 50);
    let documentCurrent = true;
    const authorizeLocal = t.mock.fn(async () => assert.fail('invalid selection must not reach author authority'));
    const pickSource = t.mock.fn(async () => {
      if (scenario === 'cancelled') return null;
      setup.setForeground(false);
      await service.invalidate();
      setup.setForeground(true);
      if (scenario === 'profile') setup.switchProfile();
      if (scenario === 'document') documentCurrent = false;
      if (scenario === 'relationship') await setup.setFriend(contact, null, true);
      if (scenario === 'other conversation') await service.conversation({ peerId: other.id });
      return 'native file selection';
    });
    const service = setup.start({ fileOutbox: { authorizeLocal } }, { pickSource, directory: () => 'media',
      async queue() { assert.fail('invalid selection must not reach storage'); } });
    const open = await service.conversation({ peerId: contact.id });
    if (scenario === 'before chooser blocked') await setup.setFriend(contact, null, true);
    assert.deepEqual(await service.queueAttachment({ peerId: contact.id, token: open.attachmentToken },
      () => documentCurrent), { status }, scenario);
    assert.equal(pickSource.mock.callCount(), picked ? 1 : 0, scenario);
    assert.equal(authorizeLocal.mock.callCount(), 0, scenario);
  }
});

test('the attachment writer checks the latest pair and device lease before staging bytes', async t => {
  for (const [scenario, status] of [['pair', 'none'], ['device', 'locked'], ['route', 'unavailable']]) {
    const setup = conversationFixture(t);
    const contact = setup.peer();
    await setup.setFriend(contact, 40);
    let current = true;
    let routeCurrent = true;
    const release = t.mock.fn();
    const service = setup.start({ fileOutbox: {
      async authorizeLocal() { return { deviceId: id('8'), originAuthorization: id('f'), requireCurrent: () => current,
        withCurrent: work => routeCurrent ? work() : null, release }; },
    } }, { async pickSource() { return 'native file selection'; }, directory: () => 'media',
      async queue(options) {
        assert.equal(options.requireCurrent(), true);
        if (scenario === 'pair') await setup.setFriend(contact, null, true);
        else if (scenario === 'route') routeCurrent = false;
        else current = false;
        return options.storage.transaction(async () => assert.fail('stale writer must not touch storage'));
      } });
    const open = await service.conversation({ peerId: contact.id });
    assert.deepEqual(await service.queueAttachment({ peerId: contact.id, token: open.attachmentToken },
      () => true), { status }, scenario);
    assert.equal(release.mock.callCount(), 1, scenario);
  }
});

test('manual attachment retry keeps the original message address and draft without opening a picker', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  const other = setup.peer();
  await setup.setFriend(contact, 40);
  await setup.setFriend(other, 50);
  const retry = t.mock.fn(async options => {
    assert.equal(options.profileId, profileId);
    assert.equal(options.peerId, contact.id);
    assert.equal(options.expectedPairRevision, 1);
    assert.equal(options.deviceId, id('8'));
    assert.equal(options.originAuthorization, id('f'));
    assert.equal(options.directory, 'media for ' + profileId);
    assert.equal(Object.hasOwn(options, 'sourcePath'), false);
    assert.equal(options.requireCurrent(), true);
    return options.storage.transaction(async () => options.messageId === messageId
      ? { status: 'queued', messageId, secret: 'storage only' } : { status: 'none' });
  });
  const authorizeLocal = t.mock.fn(async options => {
    assert.equal(options.profileId, profileId);
    assert.equal(options.peerId, contact.id);
    assert.equal(options.requireCurrent(), true);
    return { deviceId: id('8'), originAuthorization: id('f'), requireCurrent: () => true };
  });
  const service = setup.start({ async stage() { assert.fail('file retry must not stage text'); },
    fileOutbox: { authorizeLocal } }, {
    directory: scope => 'media for ' + scope, retry,
    async pickSource() { assert.fail('file retry must not open the chooser'); },
    async queue() { assert.fail('file retry must not allocate a new file'); },
  });
  const open = await service.conversation({ peerId: contact.id });
  const target = { peerId: contact.id, messageId, token: open.attachmentToken };
  await service.saveConversationDraft({ peerId: contact.id, text: 'keep this draft', token: open.draftToken });
  assert.deepEqual(await service.retryAttachment({ ...target, token: open.sendToken }, () => true), { status: 'unavailable' });
  assert.deepEqual(await service.retryAttachment({ ...target, sourcePath: 'renderer source' }, () => true), { status: 'unavailable' });
  assert.deepEqual(await service.retryAttachment({ ...target, messageId: id('0') }, () => true), { status: 'none' });
  assert.deepEqual(await service.retryAttachment(target, () => true), { status: 'queued' });
  assert.deepEqual(await service.saveConversationDraft({ peerId: contact.id, text: 'still authorizes', token: open.draftToken }),
    { status: 'saved' });
  await service.conversation({ peerId: other.id });
  assert.deepEqual(await service.retryAttachment(target, () => true), { status: 'unavailable' });
  assert.equal(retry.mock.callCount(), 2);
  assert.equal(authorizeLocal.mock.callCount(), 2);
});

test('manual attachment retry rejects pair or same-conversation token turnover before its protected writer', async t => {
  for (const [scenario, status] of [['pair', 'none'], ['token', 'locked'], ['lease', 'locked']]) {
    const setup = conversationFixture(t);
    const contact = setup.peer();
    await setup.setFriend(contact, 40);
    let author = true;
    const retry = t.mock.fn(async options => {
      if (scenario === 'pair') await setup.setFriend(contact, null, true);
      if (scenario === 'token') await service.conversation({ peerId: contact.id });
      if (scenario === 'lease') author = false;
      return options.storage.transaction(async () => assert.fail('stale writer must not retry the file'));
    });
    const service = setup.start({ fileOutbox: {
      async authorizeLocal() { return { deviceId: id('8'), originAuthorization: id('f'), requireCurrent: () => author }; },
    } }, { retry, directory: () => 'media', queue: async () => assert.fail('unexpected queue'),
      pickSource: async () => assert.fail('unexpected chooser') });
    const open = await service.conversation({ peerId: contact.id });
    assert.deepEqual(await service.retryAttachment({ peerId: contact.id, messageId, token: open.attachmentToken },
      () => true), { status }, scenario);
    assert.equal(retry.mock.callCount(), 1);
  }
});

test('the optional file worker starts only with both provider methods and rereads on resume', { timeout: 5000 }, async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 40);
  const getDeviceId = t.mock.fn(async () => id('8'));
  const missingRoute = setup.start({ fileOutbox: { getDeviceId } }, { directory: () => 'protected media' });
  const open = await missingRoute.conversation({ peerId: contact.id });
  assert.equal(open.attachmentToken, undefined, 'background provider alone does not enable the chooser');
  await missingRoute.resumeOutbox();
  assert.equal(getDeviceId.mock.callCount(), 0);
  await missingRoute.close();

  const resolveTargets = t.mock.fn(async () => assert.fail('empty protected queue has no network routes'));
  const originalTransaction = setup.store.transaction.bind(setup.store);
  let scan = Promise.withResolvers();
  setup.store.transaction = work => originalTransaction(tx => {
    const getState = tx.getState.bind(tx);
    tx.getState = async (namespace, key) => {
      if (namespace === 'dm-outgoing-file-intent' && key === profileId) scan.resolve();
      return getState(namespace, key);
    };
    return work(tx);
  });
  const service = setup.start({ fileOutbox: { getDeviceId, resolveTargets } }, { directory: () => 'protected media' });
  await service.resumeOutbox();
  await scan.promise;
  assert.equal(getDeviceId.mock.callCount(), 1);
  scan = Promise.withResolvers();
  await service.resumeOutbox();
  await scan.promise;
  assert.equal(getDeviceId.mock.callCount(), 1, 'resume wakes the original scoped device worker');
  assert.equal(resolveTargets.mock.callCount(), 0);
  await service.close();

  const started = Promise.withResolvers();
  const delayed = setup.start({ fileOutbox: {
    getDeviceId({ signal }) {
      started.resolve(signal);
      return new Promise(resolve => signal.addEventListener('abort', () => resolve(id('8')), { once: true }));
    },
    resolveTargets,
  } }, { directory: () => 'protected media' });
  await delayed.resumeOutbox();
  const duringOpen = await started.promise;
  await delayed.invalidate();
  assert.equal(duringOpen.aborted, true, 'retiring the foreground store aborts and joins file worker startup');
});

test('local media cleanup coalesces committed delete and clear and drains bounded batches outside the history writer',
  { timeout: 5000 }, async t => {
    const setup = conversationFixture(t);
    const contact = setup.peer();
    await setup.setFriend(contact, 40);
    setup.setMailbox(contact.id, 2);
    const startup = Promise.withResolvers();
    const releaseStartup = Promise.withResolvers();
    const drained = Promise.withResolvers();
    t.after(() => releaseStartup.resolve());
    let calls = 0;
    const service = setup.start(undefined, {
      directory: scope => 'media for ' + scope,
      async clean(options) {
        assert.equal(options.directory, 'media for ' + profileId);
        assert.equal(options.profileId, profileId);
        assert.equal(options.limit, 16);
        assert.equal(options.requireCurrent(), true);
        calls++;
        if (calls === 1) {
          startup.resolve();
          await releaseStartup.promise;
          return { removed: 0, more: false };
        }
        assert.equal(setup.removalWrite.mock.callCount(), 1, 'the delete was committed with cleanup queued for later');
        assert.equal(setup.clearWrite.mock.callCount(), 1, 'the clear was committed with cleanup queued for later');
        if (calls === 2) return { removed: 16, more: true };
        drained.resolve();
        return { removed: 1, more: false };
      },
    });
    assert.equal((await service.conversation({ peerId: contact.id })).status, 'ready');
    await startup.promise;
    assert.deepEqual(await service.remove({ peerId: contact.id, messageId: setup.indexedMessageId(2) }), { status: 'removed' });
    assert.deepEqual(await service.clear({ peerId: contact.id }), { status: 'cleared' });
    assert.equal(calls, 1, 'history mutations do not wait for file cleanup or start competing workers');
    releaseStartup.resolve();
    await drained.promise;
    await nextTurn();
    assert.equal(calls, 3, 'coalesced wake followed by one bounded continuation');
  });

test('failed media maintenance waits for another wake and profile replacement cancels and joins the retired worker',
  { timeout: 5000 }, async t => {
    const setup = conversationFixture(t);
    const contact = setup.peer();
    await setup.setFriend(contact, 40);
    setup.setMailbox(contact.id, 1);
    const failedBatch = Promise.withResolvers();
    const woken = Promise.withResolvers();
    const aborted = Promise.withResolvers();
    const releaseOld = Promise.withResolvers();
    const newLease = Promise.withResolvers();
    t.after(() => releaseOld.resolve());
    const calls = [];
    const service = setup.start(undefined, {
      directory: scope => 'media for ' + scope,
      async clean(options) {
        calls.push(options.profileId);
        assert.equal(options.directory, 'media for ' + options.profileId);
        if (calls.length === 1) {
          failedBatch.resolve();
          throw new Error('simulated transient filesystem failure');
        }
        if (options.profileId === profileId) {
          woken.resolve();
          await new Promise(resolve => options.signal.addEventListener('abort', resolve, { once: true }));
          assert.equal(options.requireCurrent(), false);
          await assert.rejects(options.storage.transaction(() => assert.fail('old profile cannot use the writer')), /cleanup lease ended/);
          aborted.resolve();
          await releaseOld.promise;
          return { removed: 1, more: true };
        }
        newLease.resolve();
        return { removed: 0, more: false };
      },
    });
    const archive = { peerId: contact.id, cursor: null };
    assert.equal((await service.read(archive)).status, 'ready');
    await failedBatch.promise;
    await nextTurn();
    assert.deepEqual(calls, [profileId], 'no repeated wake after maintenance failure');
    assert.deepEqual(await service.remove({ peerId: contact.id, messageId: setup.indexedMessageId(1) }), { status: 'removed' });
    await woken.promise;
    setup.switchProfile();
    const replacement = service.read(archive);
    await aborted.promise;
    assert.equal(setup.openStore.mock.callCount(), 1, 'new profile waits for old cleanup to exit');
    releaseOld.resolve();
    assert.equal((await replacement).status, 'ready');
    await newLease.promise;
    assert.deepEqual(calls, [profileId, profileId, otherProfileId]);
  });

test('delivery status reads are bounded and scoped without rotating the conversation credentials', async t => {
  const existing = id('9');
  const delay = Promise.withResolvers();
  const entered = Promise.withResolvers();
  let wait = false;
  let facts = { deliveryStatus: 'relay-accepted' };
  const statusRead = t.mock.fn(async ({ messageId }) => {
    if (wait) { entered.resolve(); await delay.promise; }
    return messageId === existing ? { messageId, ...facts, text: 'private storage-only value' } : null;
  });
  const setup = conversationFixture(t, undefined, statusRead);
  const peer = setup.peer();
  const other = setup.peer();
  await setup.setFriend(peer, 40);
  await setup.setFriend(other, 50);
  let ready = false;
  const readiness = t.mock.fn(async ({ storage, peerId, friendSinceMs, expectedPairRevision, requireCurrent }) => {
    assert.equal(peerId, peer.id);
    assert.equal(friendSinceMs, 40);
    assert.equal(Number.isSafeInteger(expectedPairRevision), true);
    return storage.transaction(() => ready && requireCurrent());
  });
  const service = setup.start({ stage: async () => ({ status: 'staged' }), textRetryRoutesReady: readiness });
  const first = await service.conversation({ peerId: peer.id });
  const args = { peerId: peer.id, token: first.deliveryToken, messageIds: [id('8'), existing] };
  assert.match(first.deliveryToken, /^[a-f0-9]{32}$/);
  let typingAudience;
  assert.equal(await service.withTypingAudience({ peerId: other.id, token: first.deliveryToken }, () => true), null);
  assert.equal(await service.withTypingAudience({ peerId: peer.id, token: first.draftToken }, () => true), null);
  assert.equal(await service.withTypingAudience({ peerId: peer.id, token: first.deliveryToken }, audience => {
    typingAudience = audience;
    return audience.requireCurrent();
  }), true);
  assert.equal(typingAudience.profileId, profileId);
  assert.equal(typingAudience.peerId, peer.id);
  assert.equal(typingAudience.friendSinceMs, 40);
  assert.match(typingAudience.episodeId, /^[a-f0-9]{64}$/);
  assert.equal(await typingAudience.storage.transaction(tx => typingAudience.verifyPair(tx)), true);
  for (const invalid of [{ ...args, messageIds: [] }, { ...args, messageIds: [existing, existing] },
    { ...args, messageIds: Array(21).fill(existing) }, { ...args, messageIds: new Array(1) },
    { ...args, profileId }, { ...args, token: first.draftToken }, { ...args, peerId: other.id }]) {
    assert.deepEqual(await service.deliveryStatuses(invalid), { status: 'invalid-request' });
  }
  assert.equal(statusRead.mock.callCount(), 0);
  assert.deepEqual(await service.deliveryStatuses(args), { status: 'ready', items: [{ messageId: existing, deliveryStatus: 'relay-accepted' }] });
  assert.deepEqual(statusRead.mock.calls[1].arguments, [{ profileId, peerId: peer.id, messageId: existing, nowMs: 100_000 }]);
  for (const exact of [{ deliveryStatus: 'queued', waitingForDevices: true },
    { deliveryStatus: 'delivery-uncertain', relayWasAccepted: true, relayStorage: 'volatile' }]) {
    facts = exact;
    assert.deepEqual(await service.deliveryStatuses(args), { status: 'ready', items: [{ messageId: existing, ...exact }] });
  }
  assert.equal(readiness.mock.callCount(), 0);
  facts = { deliveryStatus: 'expired', canRetryText: true };
  for (const routesReady of [false, true]) {
    ready = routesReady;
    assert.deepEqual(await service.deliveryStatuses(args), {
      status: 'ready', items: [{ messageId: existing, ...facts }], retryRoutesReady: routesReady,
    });
  }
  assert.equal(readiness.mock.callCount(), 2);
  assert.equal(setup.page.mock.callCount(), 1);
  assert.deepEqual(await service.saveConversationDraft({ peerId: peer.id, token: first.draftToken, text: 'preserved editor' }), { status: 'saved' });
  assert.equal((await service.sendConversation({ peerId: peer.id, token: first.sendToken, text: 'preserved sender' })).status, 'queued');

  const mayReplyToDocument = service.guardReply();
  const mayReplyToConversation = service.guardReply({ delivery: true });
  assert.equal(mayReplyToConversation(), true);
  await service.conversation({ peerId: other.id });
  assert.equal(typingAudience.requireCurrent(), false);
  assert.equal(await typingAudience.storage.transaction(tx => typingAudience.verifyPair(tx)), false);
  assert.equal(mayReplyToDocument(), true);
  assert.equal(mayReplyToConversation(), false);
  assert.deepEqual(await service.deliveryStatuses(args), { status: 'invalid-request' });
  const open = await service.conversation({ peerId: peer.id });
  await setup.setFriend(peer, null, true);
  assert.deepEqual(await service.deliveryStatuses({ ...args, token: open.deliveryToken }), { status: 'none' });
  await setup.setFriend(peer, 70);
  const reopened = await service.conversation({ peerId: peer.id });
  wait = true;
  const pending = service.deliveryStatuses({ ...args, token: reopened.deliveryToken, messageIds: [existing] });
  await entered.promise;
  setup.setForeground(false);
  // The app invalidates on the same event. The read also checks its own lease.
  const closing = service.invalidate();
  delay.resolve();
  assert.deepEqual(await pending, { status: 'locked' });
  await closing;
  setup.setForeground(true);
  assert.deepEqual(await service.deliveryStatuses({ ...args, token: reopened.deliveryToken }), { status: 'invalid-request' });
});

test('an open conversation receives read changes with interactive message policies disabled', async t => {
  const row = { messageId: id('9'), text: 'outgoing', sequence: null, direction: 'outgoing', sentAtMs: 100, deliveryStatus: 'read' };
  const setup = conversationFixture(t, undefined, undefined, {
    async readConversationTimeline() { return null; },
    async readConversationTimelineHead() { return { head: 1, inboxHead: 0 }; },
    async readConversationTimelineUpdates() { return { through: 1, inboxHead: 0, items: [], coverage: [], hasMore: false }; },
    async readConversationReadReceiptHead() { return 0; },
    async readConversationReadReceiptUpdates({ after }) {
      assert.equal(after, 0);
      return { items: [row], through: 1, hasMore: false };
    },
  });
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  const service = setup.start();
  const opened = await service.conversation({ peerId: contact.id });
  const update = await service.readConversationUpdates({ peerId: contact.id, token: opened.deliveryToken, cursor: opened.updateCursor });
  assert.deepEqual(update.changedItems, [row]);
  assert.equal(update.hasMore, false);
});

test('protected conversation deltas replay and keep the older unread coverage and draft intact', async t => {
  let inboxHead = 30;
  const reply = (sequence) => ({ messageId: sequence.toString(16).padStart(64, '0'), text: 'live text', sequence });
  const sent = { messageId: id('9'), text: 'outgoing between arrivals', sequence: null,
    direction: 'outgoing', sentAtMs: 100, deliveryStatus: 'queued' };
  const deltas = {
    10: { items: [reply(32), sent, reply(31)], coverage: [32, 31], through: 13, hasMore: true },
    13: { items: [reply(33)], coverage: [33], through: 14, hasMore: false },
    14: { items: [], coverage: [], through: 14, hasMore: false },
  };
  const readUpdates = t.mock.fn(async ({ after }) => ({ ...deltas[after], inboxHead }));
  const setup = conversationFixture(t, undefined, undefined, {
    async readConversationTimeline() { return null; },
    async readConversationTimelineHead() { return { head: 10, inboxHead }; },
    readConversationTimelineUpdates: readUpdates,
  });
  const contact = setup.peer();
  const other = setup.peer();
  await setup.setFriend(contact, 10);
  setup.setMailbox(contact.id, 30);
  const service = setup.start();
  const opened = await service.conversation({ peerId: contact.id });
  assert.equal(opened.readToken, undefined);
  assert.match(opened.updateCursor, /^[a-f0-9]{32}$/);
  assert.match(opened.nextCursor, /^[a-f0-9]{32}$/);
  assert.equal(opened.items.length, 25);
  const input = { peerId: contact.id, token: opened.deliveryToken, cursor: opened.updateCursor };
  assert.deepEqual(await service.readConversationUpdates({ ...input, token: opened.draftToken }), { status: 'invalid-request' });
  assert.deepEqual(await service.readConversationUpdates({ ...input, cursor: opened.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual(await service.readConversationUpdates({ ...input, peerId: other.id }), { status: 'invalid-request' });
  assert.equal(readUpdates.mock.callCount(), 0);

  inboxHead = 33;
  setup.setMailbox(contact.id, 33);
  const first = await service.readConversationUpdates(input);
  assert.deepEqual(first, { status: 'ready', items: [reply(32), sent, reply(31)],
    updateCursor: first.updateCursor, hasMore: true, unreadFrom: 1 });
  assert.notEqual(first.updateCursor, opened.updateCursor);
  assert.deepEqual(await service.readConversationUpdates(input), first);
  const next = { ...input, cursor: first.updateCursor };
  const second = await service.readConversationUpdates(next);
  assert.deepEqual(second.items, [reply(33)]);
  assert.equal(second.readToken, undefined, 'the unseen first-page unread gap is still open');
  assert.equal(second.hasMore, false);
  assert.deepEqual(await service.saveConversationDraft({ peerId: contact.id, token: opened.draftToken, text: 'draft kept' }),
    { status: 'saved' });

  const older = await service.conversation({ peerId: contact.id, cursor: opened.nextCursor });
  assert.deepEqual(older.items.map(row => row.sequence), [5, 4, 3, 2, 1]);
  assert.match(older.readToken, /^[a-f0-9]{32}$/);
  assert.deepEqual(await service.markConversationRead(older.readToken), { status: 'marked' });
  assert.equal(setup.markWrite.mock.calls[0].arguments[0], 30);
  const drained = await service.readConversationUpdates({ ...input, cursor: second.updateCursor });
  assert.deepEqual(drained.items, []);
  assert.equal(drained.updateCursor, second.updateCursor);
  assert.equal(drained.unreadFrom, 31);
  assert.match(drained.readToken, /^[a-f0-9]{32}$/);
  assert.deepEqual(await service.markConversationRead(drained.readToken), { status: 'marked' });
  assert.equal(setup.markWrite.mock.calls[1].arguments[0], 33);

  const replacement = await service.resumeConversation();
  assert.equal(replacement.draft, 'draft kept');
  assert.notEqual(replacement.deliveryToken, input.token);
  assert.deepEqual(await service.readConversationUpdates({ ...input, cursor: second.updateCursor }), { status: 'invalid-request' });
});

test('an empty protected conversation gets a live cursor, and revoked updates return no data', async t => {
  let inboxHead = 0;
  const pending = Promise.withResolvers();
  const release = Promise.withResolvers();
  const item = { messageId: id('6'), text: 'new incoming', sequence: 1 };
  const setup = conversationFixture(t, undefined, undefined, {
    async readConversationTimeline() { return null; },
    async readConversationTimelineHead() { return { head: inboxHead, inboxHead }; },
    async readConversationTimelineUpdates() {
      pending.resolve();
      await release.promise;
      return { through: 1, inboxHead: 1, items: [item], coverage: [1], hasMore: false };
    },
  });
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  setup.setMailbox(contact.id, 0);
  const service = setup.start();
  const opened = await service.conversation({ peerId: contact.id });
  assert.deepEqual(opened.items, []);
  assert.match(opened.updateCursor, /^[a-f0-9]{32}$/);
  inboxHead = 1;
  setup.setMailbox(contact.id, 1);
  const args = { peerId: contact.id, token: opened.deliveryToken, cursor: opened.updateCursor };
  const reading = service.readConversationUpdates(args);
  await pending.promise;
  setup.setForeground(false);
  const invalidation = service.invalidate();
  release.resolve();
  assert.deepEqual(await reading, { status: 'locked' });
  await invalidation;
  setup.setForeground(true);
  assert.deepEqual(await service.readConversationUpdates(args), { status: 'invalid-request' });
});

test('queueing text requires the current conversation and returns only a durable staged intent', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  const other = setup.peer();
  await setup.setFriend(contact, 40);
  await setup.setFriend(other, 50);
  const address = { peerId: contact.id };
  const withoutMessaging = setup.start();
  assert.equal((await withoutMessaging.conversation(address)).sendToken, undefined);
  assert.deepEqual(await withoutMessaging.sendConversation({ ...address, token: 'a'.repeat(32), text: 'private' }),
    { status: 'unavailable' });
  await withoutMessaging.close();

  const attempted = [];
  const stage = t.mock.fn(async ({ store, profileId: owner, peerId: target, expectedPairRevision, messageId, text, requireCurrent }) => {
    assert.equal(owner, profileId);
    assert.equal(target, contact.id);
    assert.equal(expectedPairRevision, 1);
    assert.deepEqual(Object.keys(store), ['transaction']);
    assert.equal(requireCurrent(), true);
    attempted.push(messageId);
    if (attempted.length === 1) throw new Error('uncertain result');
    await store.transaction(tx => tx.putState('fixture-outbox', messageId, Buffer.from(text)));
    return { status: 'staged' };
  });
  const service = setup.start({ stage });
  const first = await service.conversation(address);
  assert.match(first.sendToken, /^[a-f0-9]{32}$/);
  assert.notEqual(first.sendToken, first.draftToken);
  assert.deepEqual(await service.sendConversation({ ...address, text: 'qa17' }), { status: 'invalid-request' },
    'Raw Windows notification text cannot use the ordinary send path without a conversation token');
  assert.equal(stage.mock.callCount(), 0);
  assert.equal((await service.conversation({ ...address, cursor: first.nextCursor })).sendToken, undefined);
  assert.deepEqual(await service.saveConversationDraft({ ...address, text: 'draft text', token: first.draftToken }), { status: 'saved' });
  const intent = { ...address, text: 'private', token: first.sendToken };
  assert.deepEqual(await service.sendConversation({ ...intent, text: '  ' }), { status: 'invalid-request' });
  assert.deepEqual(await service.sendConversation({ ...intent, recipientDeviceId: 'spoof' }), { status: 'invalid-request' });
  assert.deepEqual(await service.sendConversation({ ...intent, token: first.draftToken }), { status: 'invalid-request' });
  assert.deepEqual(await service.sendConversation({ ...intent, peerId: other.id }), { status: 'invalid-request' });
  assert.deepEqual(await service.sendConversation(intent), { status: 'unavailable' });
  assert.deepEqual(await service.sendConversation({ ...intent, text: 'different after uncertainty' }), { status: 'invalid-request' });
  const openedAgain = await service.conversation(address);
  assert.notEqual(openedAgain.sendToken, first.sendToken);
  assert.deepEqual(await service.sendConversation(intent), { status: 'invalid-request' });
  const retry = { ...intent, token: openedAgain.sendToken };
  const queued = await service.sendConversation(retry);
  assert.deepEqual(queued, { status: 'queued', messageId: attempted[0], sendToken: queued.sendToken });
  assert.match(queued.sendToken, /^[a-f0-9]{32}$/);
  assert.notEqual(queued.sendToken, first.sendToken);
  assert.deepEqual(attempted, [queued.messageId, queued.messageId]);
  assert.deepEqual(await service.sendConversation(retry), { status: 'invalid-request' });
  assert.deepEqual(await setup.store.transaction(tx => tx.getState('fixture-outbox', queued.messageId)), Buffer.from(intent.text));
  const recovered = await service.conversation(address);
  assert.equal(recovered.draft, 'draft text');
  assert.equal((await service.sendConversation({ ...intent, token: recovered.sendToken })).messageId, queued.messageId);
  assert.equal(stage.mock.callCount(), 2);
});

test('an expired initial Signal packet keeps the draft and does not acknowledge a new send', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 40);
  const stage = t.mock.fn(async () => ({ status: 'signal-recovery-required' }));
  const service = setup.start({ stage });
  const peer = { peerId: contact.id };
  const initial = await service.conversation(peer);
  assert.deepEqual(await service.saveConversationDraft({ ...peer, token: initial.draftToken, text: 'private draft' }),
    { status: 'saved' });
  assert.deepEqual(await service.sendConversation({ ...peer, token: initial.sendToken, text: 'private draft' }),
    { status: 'signal-recovery-required' });
  const reopened = await service.conversation(peer);
  assert.equal(reopened.draft, 'private draft');
  assert.deepEqual(await service.sendConversation({ ...peer, token: reopened.sendToken, text: 'changed draft' }),
    { status: 'signal-recovery-required' });
  assert.equal(stage.mock.callCount(), 2);
});

test('reply sends require the current conversation, a protected target and an authorized v2 audience', async t => {
  const targetId = id('b');
  let targetVisible = true;
  const hasOutgoingReplyTarget = t.mock.fn(async (_address, _messageId, replyTo) =>
    targetVisible && replyTo.messageId === targetId && replyTo.author === 'recipient');
  const setup = conversationFixture(t, undefined, undefined, { hasOutgoingReplyTarget });
  const contact = setup.peer();
  const other = setup.peer();
  await setup.setFriend(contact, 40);
  await setup.setFriend(other, 50);
  const address = { peerId: contact.id };
  const replyTo = { messageId: targetId, direction: 'incoming' };
  let nextStageUncertain = true;
  const stage = t.mock.fn(async ({ store, messageId, text, replyTo, allowReplyV2, requireCurrent }) => {
    assert.deepEqual(replyTo, { messageId: targetId, author: 'recipient' });
    assert.equal(allowReplyV2, true);
    assert.equal(requireCurrent(), true);
    await store.transaction(tx => tx.putState('fixture-outbox', messageId, Buffer.from(text)));
    if (nextStageUncertain) {
      nextStageUncertain = false;
      throw new Error('unknown staging result');
    }
    return { status: 'already-staged' };
  });
  const withoutAuthority = setup.start({ stage });
  const unsupported = await withoutAuthority.conversation(address);
  assert.equal(unsupported.canReply, undefined);
  assert.deepEqual(await withoutAuthority.sendConversation({ ...address, token: unsupported.sendToken, text: 'reply', replyTo }),
    { status: 'unavailable' });
  assert.equal(stage.mock.callCount(), 0);
  await withoutAuthority.close();

  let authorized = false;
  const authorizeReply = t.mock.fn(async authority => {
    assert.deepEqual(Object.keys(authority), ['profileId', 'peerId', 'signal', 'requireCurrent']);
    assert.equal(authority.profileId, profileId);
    assert.equal(authority.peerId, contact.id);
    assert.equal(authority.signal.aborted, false);
    assert.equal(authority.requireCurrent(), true);
    return () => authorized;
  });
  const service = setup.start({ stage, authorizeReply });
  const first = await service.conversation(address);
  assert.equal(first.canReply, true);
  assert.equal((await service.conversation({ ...address, cursor: first.nextCursor })).canReply, undefined);
  const intent = { ...address, token: first.sendToken, text: 'reply', replyTo };
  assert.deepEqual(await service.sendConversation({ ...intent, peerId: other.id }), { status: 'invalid-request' });
  assert.deepEqual(await service.sendConversation({ ...intent, token: first.draftToken }), { status: 'invalid-request' });
  assert.deepEqual(await service.sendConversation({ ...intent, replyTo: { ...replyTo, preview: 'foreign content' } }),
    { status: 'invalid-request' });
  assert.deepEqual(await service.sendConversation({ ...intent, replyTo: { ...replyTo, direction: 'recipient' } }),
    { status: 'invalid-request' });
  assert.deepEqual(await service.sendConversation({ ...intent, replyTo: null }), { status: 'invalid-request' });
  targetVisible = false;
  assert.deepEqual(await service.sendConversation(intent), { status: 'unavailable' });
  assert.equal(authorizeReply.mock.callCount(), 0);
  targetVisible = true;
  assert.deepEqual(await service.sendConversation(intent), { status: 'unavailable' });
  assert.equal(authorizeReply.mock.callCount(), 1);
  assert.equal(stage.mock.callCount(), 0);

  authorized = true;
  assert.deepEqual(await service.sendConversation(intent), { status: 'unavailable' });
  assert.deepEqual(await service.sendConversation({ ...intent, replyTo: { ...replyTo, direction: 'outgoing' } }),
    { status: 'invalid-request' });
  assert.deepEqual(await service.sendConversation({ ...intent, replyTo: { ...replyTo, messageId: id('c') } }),
    { status: 'invalid-request' });
  const { replyTo: _, ...plain } = intent;
  assert.deepEqual(await service.sendConversation(plain), { status: 'invalid-request' });
  assert.equal(authorizeReply.mock.callCount(), 2);
  const reopened = await service.conversation(address);
  assert.deepEqual(await service.sendConversation(intent), { status: 'invalid-request' });
  const queued = await service.sendConversation({ ...intent, token: reopened.sendToken });
  assert.equal(queued.status, 'queued');
  assert.deepEqual(stage.mock.calls.map(call => call.arguments[0].messageId), [queued.messageId, queued.messageId]);
  assert.deepEqual(hasOutgoingReplyTarget.mock.calls.at(-1).arguments, [
    { senderProfileId: profileId, recipientProfileId: contact.id }, queued.messageId,
    { messageId: targetId, author: 'recipient' },
  ]);
});

test('reply send rolls back when the audience authorization expires in the protected writer', async t => {
  let targetVisible = true;
  let authorized = true;
  const setup = conversationFixture(t, undefined, undefined, {
    hasOutgoingReplyTarget: async () => targetVisible,
  });
  const contact = setup.peer();
  await setup.setFriend(contact, 40);
  const address = { peerId: contact.id };
  const stage = t.mock.fn(async ({ store, messageId, replyTo, requireCurrent }) => {
    assert.deepEqual(replyTo, { messageId: id('c'), author: 'sender' });
    return store.transaction(async tx => {
      await tx.putState('fixture-outbox', messageId, Buffer.from('private'));
      authorized = false;
      assert.equal(requireCurrent(), false);
      return { status: 'staged' };
    });
  });
  const service = setup.start({ stage, async authorizeReply() { return () => authorized; } });
  const first = await service.conversation(address);
  await service.saveConversationDraft({ ...address, token: first.draftToken, text: 'kept draft' });
  const intent = { ...address, token: first.sendToken, text: 'private', replyTo: { messageId: id('c'), direction: 'outgoing' } };
  assert.deepEqual(await service.sendConversation(intent), { status: 'unavailable' });
  const { messageId } = stage.mock.calls[0].arguments[0];
  assert.equal(await setup.store.transaction(tx => tx.getState('fixture-outbox', messageId)), null);
  authorized = true;
  targetVisible = false;
  assert.deepEqual(await service.sendConversation(intent), { status: 'unavailable' });
  assert.equal(stage.mock.callCount(), 1);
  assert.equal((await service.conversation(address)).draft, 'kept draft');
});

for (const deferred of [false, true]) {
  test('an exact committed reply recovers after quote and audience loss ' + (deferred ? 'on retry' : 'in the failing send'), async t => {
    let targetVisible = true;
    let proofAvailable = !deferred;
    let committed;
    const authorizeReply = t.mock.fn(async () => () => targetVisible);
    const setup = conversationFixture(t, undefined, undefined, {
      hasOutgoingReplyTarget: async () => targetVisible,
      async hasCommittedOutgoingIntent({ messageId }) {
        if (!proofAvailable) throw new Error('temporarily unavailable');
        return committed === messageId;
      },
    });
    const contact = setup.peer();
    await setup.setFriend(contact, 40);
    const service = setup.start({ authorizeReply, async stage({ messageId }) {
      committed = messageId;
      targetVisible = false;
      throw new Error('lost stage response');
    } });
    const address = { peerId: contact.id };
    const { sendToken } = await service.conversation(address);
    const request = { ...address, token: sendToken, text: 'reply', replyTo: { messageId: id('c'), direction: 'incoming' } };
    const firstResult = await service.sendConversation(request);
    if (deferred) {
      assert.deepEqual(firstResult, { status: 'unavailable' });
      proofAvailable = true;
    }
    const recovered = deferred ? await service.sendConversation(request) : firstResult;
    assert.equal(recovered.status, 'queued');
    assert.equal(recovered.messageId, committed);
    assert.equal(authorizeReply.mock.callCount(), 1);
  });
}

for (const wasCommitted of [true, false]) {
  test('a changed draft requires a new send after an uncertain quoted intent ' + (wasCommitted ? 'committed' : 'rolled back'), async t => {
    let proofAvailable = false;
    const stage = t.mock.fn(async ({ replyTo }) => {
      if (replyTo) throw new Error('lost stage response');
      return { status: 'staged' };
    });
    const hasCommittedOutgoingIntent = t.mock.fn(async () => {
      if (!proofAvailable) throw new Error('temporarily unavailable');
      return wasCommitted;
    });
    const setup = conversationFixture(t, undefined, undefined, {
      hasOutgoingReplyTarget: async () => true, hasCommittedOutgoingIntent,
    });
    const contact = setup.peer();
    await setup.setFriend(contact, 40);
    const service = setup.start({ stage, async authorizeReply() { return () => true; } });
    const address = { peerId: contact.id };
    const { sendToken, draftToken } = await service.conversation(address);
    const draft = { ...address, token: draftToken, text: 'keep my draft' };
    await service.saveConversationDraft(draft);
    const plain = { ...address, token: sendToken, text: draft.text };
    const quote = { messageId: id('c'), direction: 'incoming' };
    assert.deepEqual(await service.sendConversation({ ...plain, replyTo: quote }), { status: 'unavailable' });
    assert.deepEqual(await service.sendConversation(plain), { status: 'unavailable' });
    assert.equal(stage.mock.callCount(), 1);
    proofAvailable = true;
    const resolution = await service.sendConversation(plain);
    const original = stage.mock.calls[0].arguments[0];
    assert.deepEqual(resolution, wasCommitted
      ? { status: 'recovered', messageId: original.messageId, sendToken: resolution.sendToken }
      : { status: 'retry-ready', sendToken: resolution.sendToken });
    assert.equal(stage.mock.callCount(), 1);
    assert.equal(hasCommittedOutgoingIntent.mock.calls.at(-1).arguments[0].messageId, original.messageId);
    assert.deepEqual(hasCommittedOutgoingIntent.mock.calls.at(-1).arguments[0].replyTo,
      { messageId: quote.messageId, author: 'recipient' });
    const replacement = await service.sendConversation({ ...plain, token: resolution.sendToken });
    assert.equal(replacement.status, 'queued');
    assert.notEqual(replacement.messageId, original.messageId);
    assert.equal(stage.mock.callCount(), 2);
    assert.equal((await service.conversation(address)).draft, draft.text);
  });
}

async function setPendingFixtureRequest(setup, peer, { incoming = true, changedAtMs = 60 } = {}) {
  const pairs = new FriendsPairStore({ storage: setup.store, localProfileId: profileId });
  const previous = await pairs.readPair(profileId, peer.id);
  const request = {
    requestId: id(incoming ? 'a' : 'b'), requestDigest: id('c'),
    senderProfileId: incoming ? peer.id : profileId, recipientProfileId: incoming ? profileId : peer.id,
    status: 'pending', issuedAtMs: 20, expiresAtMs: 110_000,
  };
  assert(await pairs.compareAndSetPair(profileId, peer.id, previous, {
    peerRoot: peer.root, peerTrust: 'tofu',
    pair: { localProfileId: profileId, peerProfileId: peer.id, changedAtMs, friendSinceMs: null, blocked: false,
      closedThroughMs: 0, revision: (previous?.pair.revision ?? 0) + 1, requests: [request] },
  }));
  return request;
}

function observeConsentReads(store, onRead) {
  const transaction = store.transaction.bind(store);
  store.transaction = work => transaction(tx => {
    const getState = tx.getState.bind(tx);
    tx.getState = async (namespace, key) => {
      const value = await getState(namespace, key);
      if (namespace === 'friends-accepted-consent') onRead?.(key);
      return Buffer.isBuffer(value) ? Buffer.from(value) : value;
    };
    return work(tx);
  });
}

async function acceptFixtureConsent(store, contact, request) {
  const peers = new FriendsPairStore({ storage: store, localProfileId: profileId });
  const nowMs = 100_000;
  const route = { origin: 'https://relay.pawtalk.net', relayId: id('1'), generationId: id('2'), tlsFingerprint: id('3') };
  const incoming = request.recipientProfileId === profileId;
  const context = { direction: incoming ? 'incoming' : 'outgoing', localProfileId: profileId, peerProfileId: contact.id,
    localDeviceId: id('4'), peerDeviceId: id('5'), requestId: request.requestId, requestDigest: request.requestDigest,
    expiresAtMs: request.expiresAtMs, peerRoot: contact.root,
    peerSignalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 24)]).toString('base64url'), route };
  await store.transaction(async tx => {
    const previous = await peers.readPairFromTransaction(tx, profileId, contact.id);
    const pair = { ...previous.pair, revision: previous.pair.revision + 1, changedAtMs: nowMs, friendSinceMs: nowMs,
      requests: [{ ...request, status: 'accepted' }] };
    assert.ok(await peers.compareAndSetPairFromTransaction(tx, profileId, contact.id, previous, { ...previous, pair }));
    assert.ok(await saveFirstContactReturnFromTransaction(tx, context));
    const locator = await readFirstContactReturnFromTransaction(tx, context, nowMs);
    await stageAcceptedConsentFromTransaction(tx, { selectedRoute: route, locator, pair, nowMs, expiresAtMs: request.expiresAtMs,
      proof: { kind: 'accept', actorProfileId: request.recipientProfileId, requestId: request.requestId, requestDigest: request.requestDigest } });
  });
}

test('accepted consent runs only with a trusted provider and wakes after local acceptance commits', { timeout: 5000 }, async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const setup = conversationFixture(t);
  const contact = setup.peer();
  const subscribeChanges = t.mock.fn(() => assert.fail('subscription without authority'));
  const absent = setup.start({ acceptedConsent: { subscribeChanges } });
  await absent.resumeOutbox();
  assert.equal(setup.openStore.mock.callCount(), 0);
  await absent.close();

  const request = await setPendingFixtureRequest(setup, contact);
  let scans = 0;
  observeConsentReads(setup.store, () => { scans++; });
  const authorize = t.mock.fn(async input => {
    assert.equal(input.operation, 'confirm');
    assert.equal(input.context.peerProfileId, contact.id);
    assert.equal(input.context.requestId, request.requestId);
    assert.equal(input.requireCurrent(), true);
    const pair = await input.storage.transaction(tx => new FriendsPairStore({ storage: input.storage, localProfileId: profileId })
      .readPairFromTransaction(tx, profileId, contact.id));
    assert.equal(pair.pair.requests[0].status, 'accepted');
    return null;
  });
  const service = setup.start({ acceptedConsent: { authorize }, requestActions: {
    listPendingResolutions: async () => ({ items: [], nextCursor: null }),
    submitResolution: () => assert.fail('fixture provides no queued network proof'),
    async resolveRequest({ store, kind }) {
      assert.equal(kind, 'accept');
      await acceptFixtureConsent(store, contact, request);
      return { status: 'queued' };
    },
  } });
  const requests = await service.requests({ cursor: null });
  t.mock.timers.tick(0);
  await nextTurn();
  assert.equal(scans, 1);
  assert.equal(authorize.mock.callCount(), 0);
  assert.deepEqual(await service.resolveRequest({ peerId: contact.id, token: requests.rows[0].actionToken, kind: 'accept' }),
    { status: 'queued' });
  t.mock.timers.tick(0);
  await nextTurn();
  assert.equal(authorize.mock.callCount(), 1);
  t.mock.timers.tick(2499);
  await nextTurn();
  assert.equal(authorize.mock.callCount(), 1, 'unresolved work does not hot-loop');
  t.mock.timers.tick(2501);
  await nextTurn();
  assert.equal(authorize.mock.callCount(), 2, 'the existing Relay retry budget wakes unresolved work');
  await service.close();
});

test('installing a new active route wakes gallery proof publication without read receipts', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const setup = conversationFixture(t);
  const peer = setup.peer();
  await setup.setFriend(peer, 10);
  observeConsentReads(setup.store);
  let first = true;
  const snapshot = { status: 'active-snapshot', expiresAtMs: 200_000 };
  const refreshActiveRoutes = t.mock.fn(async () => {
    if (!first) return {};
    first = false;
    return { activeSnapshots: [snapshot] };
  });
  const service = setup.start({ acceptedConsent: { authorize: async () => null, publishGalleryCapability: true,
    refreshActiveRoutes, onActiveSnapshot: async value => value.snapshot === snapshot } });
  await service.conversation({ peerId: peer.id });
  t.mock.timers.tick(0);
  await nextTurn();
  assert.equal(refreshActiveRoutes.mock.callCount(), 1);
  t.mock.timers.tick(0);
  await nextTurn();
  assert.equal(refreshActiveRoutes.mock.callCount(), 2);
  await service.close();
});

test('installing a new active route wakes text waiting for exact device consent', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const setup = conversationFixture(t);
  const peer = setup.peer();
  await setup.setFriend(peer, 10);
  observeConsentReads(setup.store);
  const firstScan = Promise.withResolvers();
  const releaseSnapshot = Promise.withResolvers();
  const snapshot = { status: 'active-snapshot', expiresAtMs: 200_000 };
  const processPendingText = t.mock.fn(async () => {
    firstScan.resolve();
    return { committed: 0 };
  });
  const refreshActiveRoutes = t.mock.fn(async () => {
    await firstScan.promise;
    await releaseSnapshot.promise;
    return { activeSnapshots: [snapshot] };
  });
  const service = setup.start({ processPendingText, acceptedConsent: {
    authorize: async () => null, refreshActiveRoutes,
    onActiveSnapshot: async value => value.snapshot === snapshot,
  } });
  await service.conversation({ peerId: peer.id });
  t.mock.timers.tick(0);
  await firstScan.promise;
  for (let i = 0; i < 4; i++) await nextTurn();
  assert.equal(processPendingText.mock.callCount(), 1);
  releaseSnapshot.resolve();
  for (let i = 0; i < 4; i++) await nextTurn();
  t.mock.timers.tick(0);
  for (let i = 0; i < 4; i++) await nextTurn();
  assert.equal(processPendingText.mock.callCount(), 2,
    'a newly active exact route must immediately retry the durable text intent');
  await service.close();
});

test('a committed read wakes the capability worker, and locking aborts its native delivery lease', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const setup = conversationFixture(t);
  const peer = setup.peer();
  await setup.setFriend(peer, 10);
  setup.setMailbox(peer.id, 1);
  observeConsentReads(setup.store);
  setup.store.delivery = () => setup.store;
  const started = Promise.withResolvers();
  const events = [];
  const observations = [{ status: 'active-snapshot', expiresAtMs: 200_000 }];
  const refreshActiveRoutes = t.mock.fn(async ({ storage, signal }) => {
    assert.equal(typeof storage.delivery, 'function');
    const saved = await storage.transaction(tx => tx.readIncomingUnread({ profileId, peerId: peer.id }));
    if (saved.readThrough === 0) return { activeSnapshots: observations };
    started.resolve();
    await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }));
    events.push('read worker stopped');
    return {};
  });
  setup.store.close = async () => { events.push('store closed'); };
  const service = setup.start({ acceptedConsent: { authorize: async () => null, sendReadReceipts: true, refreshActiveRoutes,
    onActiveSnapshot: async () => false } });
  const open = await service.conversation({ peerId: peer.id });
  t.mock.timers.tick(0);
  await nextTurn();
  assert.equal(refreshActiveRoutes.mock.callCount(), 1);
  t.mock.timers.tick(0);
  await nextTurn();
  assert.equal(refreshActiveRoutes.mock.callCount(), 1, 'the same route observation does not start another pass');
  assert.deepEqual(await service.markConversationRead(open.readToken), { status: 'marked' });
  t.mock.timers.tick(0);
  await started.promise;
  await service.invalidate();
  assert.deepEqual(events, ['read worker stopped', 'store closed']);
});

test('accepted consent coalesces route wakes and joins both a running pass and its subscription before profile close',
  { timeout: 5000 }, async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const setup = conversationFixture(t);
    const contact = setup.peer();
    const request = await setPendingFixtureRequest(setup, contact, { incoming: false });
    observeConsentReads(setup.store);
    await acceptFixtureConsent(setup.store, contact, request);
    const first = Promise.withResolvers();
    const second = Promise.withResolvers();
    const release = Promise.withResolvers();
    const events = [];
    const subscriptions = [];
    let attempts = 0;
    t.after(() => release.resolve());
    const authorize = t.mock.fn(async input => {
      if (++attempts === 1) {
        first.resolve(input);
        await release.promise;
      } else {
        second.resolve(input);
        await new Promise(resolve => input.signal.addEventListener('abort', resolve, { once: true }));
        events.push('pass stopped');
      }
      return null;
    });
    setup.store.close = async () => { events.push('store closed'); };
    const service = setup.start({ acceptedConsent: { authorize, async subscribeChanges(input) {
      subscriptions.push(input);
      return () => { events.push('unsubscribed'); };
    } } });
    await service.resumeOutbox();
    t.mock.timers.tick(0);
    await first.promise;
    const [original] = subscriptions;
    assert.equal(original.profileId, profileId);
    assert.equal(original.requireCurrent(), true);
    original.wake();
    original.wake();
    await service.resumeOutbox();
    t.mock.timers.tick(0);
    assert.equal(authorize.mock.callCount(), 1);
    release.resolve();
    await nextTurn();
    t.mock.timers.tick(0);
    const inFlight = await second.promise;
    assert.equal(authorize.mock.callCount(), 2);

    setup.switchProfile(otherProfileId);
    await service.resumeOutbox();
    assert.equal(inFlight.signal.aborted, true);
    assert.equal(original.signal.aborted, true);
    assert.ok(events.indexOf('unsubscribed') >= 0 && events.indexOf('unsubscribed') < events.indexOf('store closed'));
    assert.ok(events.indexOf('pass stopped') >= 0 && events.indexOf('pass stopped') < events.indexOf('store closed'));
    assert.equal(subscriptions[1].profileId, otherProfileId);
    original.wake();
    t.mock.timers.tick(30_000);
    await nextTurn();
    assert.equal(authorize.mock.callCount(), 2, 'a retired provider or a different profile cannot restart the old pass');
    await service.close();
  });

test('incoming request token binds exact pair revision and queues before a separate profile submission', { timeout: 5000 }, async t => {
  const setup = conversationFixture(t);
  const sender = setup.peer();
  const other = setup.peer();
  const request = await setPendingFixtureRequest(setup, sender);
  await setPendingFixtureRequest(setup, other, { incoming: false });
  const ordinary = setup.start();
  const defaultPage = await ordinary.requests({ cursor: null });
  assert.equal(defaultPage.rows.length, 2);
  assert(defaultPage.rows.every(row => row.actionToken === undefined));
  assert.deepEqual(await ordinary.resolveRequest({ peerId: sender.id, token: '0'.repeat(32), kind: 'accept' }),
    { status: 'unavailable' });
  await ordinary.close();

  const enteredSubmit = Promise.withResolvers();
  const releaseSubmit = Promise.withResolvers();
  const submitReturned = Promise.withResolvers();
  t.after(() => releaseSubmit.resolve());
  let stageInput;
  const closeEvents = [];
  setup.store.close = async () => { closeEvents.push('close'); };
  const service = setup.start({ requestActions: {
    async listPendingResolutions({ store }) {
      const packet = await store.transaction(tx => tx.getState('fixture-request-resolution', request.requestId));
      return { items: packet ? [{ peerProfileId: sender.id, requestId: request.requestId }] : [], nextCursor: null };
    },
    async resolveRequest(input) {
      stageInput = input;
      const { store, peerId, expectedPairRevision, kind } = input;
      assert.equal(kind, 'decline');
      assert.equal(peerId, sender.id);
      assert.equal(expectedPairRevision, 2);
      assert.equal(input.requestId, request.requestId);
      await store.transaction(async tx => {
        const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
        const snapshot = await pairs.readPairFromTransaction(tx, profileId, peerId);
        const settled = { ...snapshot.pair, revision: snapshot.pair.revision + 1, changedAtMs: 100_000,
          requests: snapshot.pair.requests.map(row => ({ ...row, status: 'declined' })) };
        assert(await pairs.compareAndSetPairFromTransaction(tx, profileId, peerId, snapshot, { ...snapshot, pair: settled }));
        await tx.putState('fixture-request-resolution', input.requestId, Buffer.from('durable'));
      });
      return { status: 'queued' };
    },
    async submitResolution(input) {
      assert.notEqual(input.signal, stageInput.signal);
      assert.equal(input.expectedPairRevision, undefined);
      assert.equal(input.kind, undefined);
      assert.equal(input.token, undefined);
      assert.equal(input.peerId, sender.id);
      assert.equal(input.requestId, request.requestId);
      assert.deepEqual(await input.store.transaction(tx => tx.getState('fixture-request-resolution', request.requestId)),
        Buffer.from('durable'));
      enteredSubmit.resolve(input.signal);
      await releaseSubmit.promise;
      closeEvents.push('submit ended');
      submitReturned.resolve();
    },
  } });
  const page = await service.requests({ cursor: null });
  const incoming = page.rows.find(row => row.peerId === sender.id);
  assert.deepEqual(incoming, { peerId: sender.id, direction: 'incoming', expiresAtMs: request.expiresAtMs,
    actionToken: incoming.actionToken });
  assert.match(incoming.actionToken, /^[a-f0-9]{32}$/);
  assert.deepEqual(page.rows.find(row => row.peerId === other.id),
    { peerId: other.id, direction: 'outgoing', expiresAtMs: request.expiresAtMs });
  const press = (token, peerId = sender.id) => service.resolveRequest({ peerId, token, kind: 'decline' });
  assert.deepEqual(await press(incoming.actionToken, other.id), { status: 'invalid-request' });
  await setPendingFixtureRequest(setup, sender, { changedAtMs: 80 });
  assert.deepEqual(await press(incoming.actionToken), { status: 'none' });
  assert.equal(stageInput, undefined);
  const refreshed = (await service.requests({ cursor: null })).rows.find(row => row.peerId === sender.id);
  assert.notEqual(refreshed.actionToken, incoming.actionToken);
  assert.deepEqual(await press(refreshed.actionToken), { status: 'queued' });
  assert.deepEqual(await press(refreshed.actionToken), { status: 'invalid-request' });
  const signal = await enteredSubmit.promise;
  setup.setForeground(false);
  const closed = service.invalidate();
  assert.equal(signal.aborted, true);
  assert.deepEqual(closeEvents, []);
  releaseSubmit.resolve();
  await submitReturned.promise;
  await closed;
  assert.deepEqual(closeEvents, ['submit ended', 'close']);
});

test('request staging rolls back when foreground is withdrawn before commit', { timeout: 5000 }, async t => {
  const setup = conversationFixture(t);
  const sender = setup.peer();
  const request = await setPendingFixtureRequest(setup, sender);
  const wrote = Promise.withResolvers();
  const release = Promise.withResolvers();
  const closeEvents = [];
  t.after(() => release.resolve());
  setup.store.close = async () => { closeEvents.push('close'); };
  const service = setup.start({ requestActions: {
    async listPendingResolutions() { return { items: [], nextCursor: null }; },
    async resolveRequest({ store, signal }) {
      try {
        return await store.transaction(async tx => {
          await tx.putState('fixture-request-resolution', request.requestId, Buffer.of(1));
          wrote.resolve(signal);
          await release.promise;
          return { status: 'queued' };
        });
      } finally {
        closeEvents.push('stage ended');
      }
    },
    async submitResolution() { assert.fail('revoked request cannot submit'); },
  } });
  const { rows: [row] } = await service.requests({ cursor: null });
  const resolving = service.resolveRequest({ peerId: sender.id, token: row.actionToken, kind: 'accept' });
  const signal = await wrote.promise;
  setup.setForeground(false);
  const closed = service.invalidate();
  assert.equal(signal.aborted, true);
  assert.deepEqual(closeEvents, []);
  release.resolve();
  assert.deepEqual(await resolving, { status: 'locked' });
  await closed;
  assert.deepEqual(closeEvents, ['stage ended', 'close']);
  assert.equal(await setup.store.transaction(tx => tx.getState('fixture-request-resolution', request.requestId)), null);
  setup.setForeground(true);
  assert.deepEqual(await service.resolveRequest({ peerId: sender.id, token: row.actionToken, kind: 'accept' }),
    { status: 'invalid-request' });
});

test('foreground inbox-only provider resumes and drains late routes before the profile store closes', { timeout: 5000 }, async t => {
  const setup = conversationFixture(t);
  const opening = Promise.withResolvers();
  const release = Promise.withResolvers();
  t.after(() => release.resolve());
  const events = [];
  let replaceRoutes;
  let scope;
  const deviceId = id('9');
  setup.store.close = async () => { events.push('store closed'); };
  const service = setup.start({ inbox: {
    async getDeviceId({ profileId: owner, signal }) {
      assert.equal(owner, profileId);
      assert.equal(signal.aborted, false);
      return deviceId;
    },
    subscribeRoutes(input) {
      scope = input;
      replaceRoutes = input.replaceRoutes;
      assert.equal(input.profileId, profileId);
      assert.equal(input.deviceId, deviceId);
      assert.equal(replaceRoutes([{
        id: 'trusted fixture', expiresAtMs: Math.floor(performance.now()) + 10_000,
        async open(signal) {
          opening.resolve(signal);
          await release.promise;
          return { close() { events.push('mailbox closed'); } };
        },
      }]), true);
      return () => { events.push('unsubscribed'); };
    },
    async resolvePeer() { assert.fail('a late route must never reach peer discovery'); },
  } });
  await service.resumeOutbox();
  const routeSignal = await opening.promise;
  setup.setForeground(false);
  const revoked = service.invalidate();
  assert.equal(scope.signal.aborted, true);
  assert.equal(routeSignal.aborted, true);
  assert.equal(replaceRoutes([]), false);
  assert(!events.includes('store closed'));
  release.resolve();
  await revoked;
  assert.deepEqual(events.slice(0, 2).sort(), ['mailbox closed', 'unsubscribed']);
  assert.equal(events[2], 'store closed');
});

test('a committed standby device receipt refreshes the timeline only under current foreground authority', { timeout: 5000 }, async t => {
  const setup = conversationFixture(t);
  const observed = Promise.withResolvers();
  const timelineChanged = t.mock.fn();
  const service = setup.start({ inbox: {
    async getDeviceId() { return id('9'); },
    subscribeRoutes({ replaceRoutes }) {
      replaceRoutes([{
        id: 'standby receipt fixture', expiresAtMs: Math.floor(performance.now()) + 10_000,
        async open() { return { close() {} }; },
        async processPage({ onTextCommitted }) {
          const activity = [];
          onTextCommitted('unknown-receipt');
          await Promise.resolve();
          activity.push(timelineChanged.mock.callCount());
          onTextCommitted('friends-device-receipt');
          await Promise.resolve();
          activity.push(timelineChanged.mock.callCount());
          onTextCommitted('friends-device-receipt');
          setup.setForeground(false);
          await Promise.resolve();
          activity.push(timelineChanged.mock.callCount());
          observed.resolve(activity);
          return { processed: 0, deferred: 0, skipped: 0, failed: 0, nextCursor: null };
        },
      }]);
      return () => {};
    },
    async resolvePeer() { assert.fail('this fixture supplies only trusted timeline notifications'); },
  } }, undefined, timelineChanged);

  await service.resumeOutbox();
  assert.deepEqual(await observed.promise, [0, 1, 1]);
});

test('foreground outbox resumes the same writer, wakes after staging, and drains before profile close', { timeout: 5000 }, async t => {
  const packets = new Map();
  const setup = conversationFixture(t, undefined, undefined, {
    async encryptMessage() { return Buffer.from('fixture ciphertext'); },
    async saveOutgoing(address, ciphertext) { packets.set(address.envelopeId, { ciphertext, receiptDigest: null }); },
    async getOutgoing(address) { return packets.get(address.envelopeId) ?? null; },
  });
  const peer = setup.peer();
  await setup.setFriend(peer, 40);
  const address = { senderProfileId: profileId, senderDeviceId: id('3'), recipientProfileId: peer.id,
    recipientDeviceId: id('4'), envelopeId: id('5') };
  const initialScan = Promise.withResolvers();
  const transaction = setup.store.transaction.bind(setup.store);
  setup.store.transaction = async callback => {
    let scanned = false;
    const result = await transaction(tx => callback({
      ...tx,
      async getState(namespace, key) {
        if (namespace === 'dm-outgoing-text-queue') scanned = true;
        return tx.getState(namespace, key);
      },
    }));
    if (scanned) initialScan.resolve();
    return result;
  };
  const routed = Promise.withResolvers();
  const allowRouteToReturn = Promise.withResolvers();
  const stopped = Promise.withResolvers();
  t.after(() => allowRouteToReturn.resolve());
  const events = [];
  setup.store.close = async () => { events.push('closed'); };
  const getDeviceId = t.mock.fn(async ({ profileId: owner }) => {
    assert.equal(owner, profileId);
    return address.senderDeviceId;
  });
  const service = setup.start({
    async stage({ store, messageId, text, requireCurrent }) {
      return outgoing.stageOutgoingDMText({ storage: store, address, messageId, text,
        expiresAtMs: 110_000, requireCurrent, now: () => 100_000 });
    },
    outbox: {
      getDeviceId,
      async resolveRoute(candidate, signal) {
        routed.resolve({ candidate, signal });
        await allowRouteToReturn.promise;
        events.push('route stopped');
        stopped.resolve();
        return null;
      },
    },
  });
  setup.setForeground(false);
  await service.resumeOutbox();
  assert.equal(setup.openStore.mock.callCount(), 0);
  setup.setForeground(true);
  await service.resumeOutbox();
  await initialScan.promise;
  const { sendToken } = await service.conversation({ peerId: peer.id });
  assert.equal((await service.sendConversation({ peerId: peer.id, token: sendToken, text: 'protected message' })).status, 'queued');
  const { candidate, signal } = await routed.promise;
  assert.deepEqual(candidate, address);
  assert.equal(setup.openStore.mock.callCount(), 1);
  assert.equal(getDeviceId.mock.callCount(), 1);
  assert.equal(signal.aborted, false);
  // Starting another conversation may withdraw the old renderer capability,
  // while this independently authorized profile lease stays live.
  await service.conversation({ peerId: peer.id });
  assert.equal(signal.aborted, false);
  setup.setForeground(false);
  const invalidated = service.invalidate();
  assert.equal(signal.aborted, true);
  assert.deepEqual(events, []);
  allowRouteToReturn.resolve();
  await stopped.promise;
  await invalidated;
  assert.deepEqual(events, ['route stopped', 'closed']);
});

test('interactive action binds the visible conversation and revokes a delayed target resolution', { timeout: 5000 }, async t => {
  const setup = conversationFixture(t, undefined, undefined, { readConversationTimeline: async () => ({ items: [], nextCursor: null }) });
  const peer = setup.peer();
  const other = setup.peer();
  await setup.setFriend(peer, 40);
  await setup.setFriend(other, 50);
  const timelineChanged = t.mock.fn();
  const target = { targetDeviceIds: [id('3')], expiresAtMs: 110_000 };
  const started = Promise.withResolvers();
  const release = Promise.withResolvers();
  t.after(release.resolve);
  let hold = false;
  const stageAction = t.mock.fn(async request => {
    assert.equal(request.requireCurrent(), true);
    return { status: 'staged', historyChanged: true, privateField: 'must not reach IPC' };
  });
  const stageCreate = t.mock.fn(async request => {
    assert.equal(request.requireCurrent(), true);
    return { status: 'already-staged' };
  });
  const service = setup.start({ interactiveHistoryLimits: { maxEventBytes: 2048, maxEvents: 32, maxJournalBytes: 8192 },
    interactiveOutbox: {
      pageLimit: 3, getDeviceId: () => id('4'), resolveRoute: () => null,
      openOutbox: () => ({ stageAction, stageCreate, list: async () => ({ items: [], nextCursor: null }), readPrepared: () => null }),
      async resolveActionTargets(options) {
        assert.deepEqual([options.profileId, options.peerId, options.pairRevision], [profileId, peer.id, 1]);
        if (!hold) return target;
        started.resolve();
        await release.promise;
        assert.equal(options.requireCurrent(), false);
        return target;
      },
    } }, undefined, timelineChanged);
  const opened = await service.conversation({ peerId: peer.id });
  assert.equal(opened.canInteract, true);
  assert.equal(opened.canCreateInteractive, true);
  const input = { peerId: peer.id, token: opened.deliveryToken, messageId, direction: 'incoming',
    action: { kind: 'vote', choiceId: 'option-' + id('b') } };
  assert.deepEqual(await service.actOnInteractiveMessage({ ...input, peerId: other.id }), { status: 'invalid-request' });
  assert.deepEqual(await service.actOnInteractiveMessage({ ...input, action: { ...input.action, envelopeId: id('5') } }), { status: 'invalid-request' });
  assert.deepEqual(await service.actOnInteractiveMessage(input), { status: 'queued' });
  const { requireCurrent, ...bound } = stageAction.mock.calls[0].arguments[0];
  const { token, ...data } = input;
  assert.deepEqual(bound, { ...data, ...target, expectedPairRevision: 1 });
  const creation = { peerId: peer.id, token: opened.deliveryToken, operationId: '9'.repeat(32),
    creation: { kind: 'poll', title: ' Weekend ', options: [' Saturday ', 'Sunday'], showInterim: false } };
  assert.deepEqual(await service.createInteractiveMessage({ ...creation, creation: { ...creation.creation,
    role: 'author' } }), { status: 'invalid-request' });
  assert.deepEqual(await service.createInteractiveMessage(creation), { status: 'queued' });
  const { requireCurrent: checkCreation, ...creationBound } = stageCreate.mock.calls[0].arguments[0];
  assert.equal(checkCreation(), true);
  assert.deepEqual(creationBound, { peerId: peer.id, operationId: creation.operationId, expectedPairRevision: 1,
    ...target, creation: { ...creation.creation, title: 'Weekend', options: ['Saturday', 'Sunday'] } });
  await nextTurn();
  assert.equal(timelineChanged.mock.callCount(), 1);
  hold = true;
  const delayed = service.actOnInteractiveMessage(input);
  await started.promise;
  assert.deepEqual(await service.actOnInteractiveMessage(input), { status: 'busy' });
  assert.equal((await service.conversation({ peerId: other.id })).status, 'ready');
  release.resolve();
  assert.deepEqual(await delayed, { status: 'locked' });
  assert.equal(requireCurrent(), false);
  assert.equal(checkCreation(), false);
  assert.equal(stageAction.mock.callCount(), 1);
});

test('foreground interactive outbox resumes its protected lane and relinquishes it before store close', { timeout: 5000 }, async t => {
  const setup = conversationFixture(t);
  const address = { senderProfileId: profileId, senderDeviceId: id('3'), recipientProfileId: setup.peer().id,
    recipientDeviceId: id('4'), envelopeId: id('5') };
  const getDeviceId = t.mock.fn(async ({ profileId: owner, signal }) => {
    assert.equal(owner, profileId);
    assert.equal(signal.aborted, false);
    return address.senderDeviceId;
  });
  const missingPolicy = setup.start({ interactiveOutbox: {
    getDeviceId,
    openOutbox: () => assert.fail('missing page limit must not start an interactive outbox'),
    resolveRoute: () => assert.fail('missing page limit must not resolve routes'),
  } });
  await missingPolicy.resumeOutbox();
  assert.equal(setup.openStore.mock.callCount(), 0);
  assert.equal(getDeviceId.mock.callCount(), 0);
  await missingPolicy.close();

  const firstScan = Promise.withResolvers();
  const nextForeground = Promise.withResolvers();
  const routed = Promise.withResolvers();
  const release = Promise.withResolvers();
  t.after(() => release.resolve());
  const events = [];
  const scopes = [];
  let queued = false;
  setup.store.close = async () => { events.push('store closed'); };
  const service = setup.start({ interactiveOutbox: {
    pageLimit: 3,
    getDeviceId,
    openOutbox(owner) {
      assert.equal(owner.profileId, profileId);
      assert.equal(owner.deviceId, address.senderDeviceId);
      assert.equal(owner.requireCurrent(), true);
      assert.equal(owner.signal.aborted, false);
      const generation = scopes.push(owner);
      return {
        async list(request) {
          assert.deepEqual(request, { limit: 3, cursor: null });
          assert.equal(owner.requireCurrent(), true);
          await owner.storage.transaction(tx => tx.getState('test-interactive-outbox', profileId));
          (generation === 1 ? firstScan : nextForeground).resolve();
          return { items: queued ? [{ address, expiresAtMs: 110_000 }] : [], nextCursor: null };
        },
        readPrepared() { assert.fail('resolver supplies no authorized route'); },
      };
    },
    async resolveRoute(candidate, signal) {
      routed.resolve({ candidate, signal });
      await release.promise;
      events.push('route stopped');
      return null;
    },
  } });
  setup.setForeground(false);
  await service.resumeOutbox();
  assert.equal(setup.openStore.mock.callCount(), 0);
  setup.setForeground(true);
  await service.resumeOutbox();
  await firstScan.promise;
  queued = true;
  await service.resumeOutbox();
  const { candidate, signal } = await routed.promise;
  assert.deepEqual(candidate, address);
  assert.equal(signal.aborted, false);
  assert.equal(setup.openStore.mock.callCount(), 1);
  assert.equal(getDeviceId.mock.callCount(), 1);
  assert.equal(scopes.length, 1, 'resume wakes the existing protected interactive lane');

  setup.setForeground(false);
  const revoked = service.invalidate();
  assert.equal(signal.aborted, true);
  assert.equal(scopes[0].signal.aborted, true);
  assert.equal(scopes[0].requireCurrent(), false);
  await assert.rejects(scopes[0].storage.transaction(() => assert.fail('a revoked interactive writer cannot enter')), /lease ended/);
  assert.deepEqual(events, []);
  release.resolve();
  await revoked;
  assert.deepEqual(events, ['route stopped', 'store closed']);

  queued = false;
  setup.setForeground(true);
  await service.resumeOutbox();
  await nextForeground.promise;
  assert.equal(scopes.length, 2);
  assert.equal(scopes[1].signal.aborted, false);
  assert.equal(getDeviceId.mock.callCount(), 2);
  assert.equal(setup.openStore.mock.callCount(), 2);
});

test('foreground revocation aborts an interactive outbox factory before its late worker can start', { timeout: 5000 }, async t => {
  const setup = conversationFixture(t);
  const opening = Promise.withResolvers();
  const release = Promise.withResolvers();
  t.after(() => release.resolve());
  const events = [];
  setup.store.close = async () => { events.push('store closed'); };
  const service = setup.start({ interactiveOutbox: {
    pageLimit: 1,
    async getDeviceId() { return id('3'); },
    async openOutbox({ signal }) {
      opening.resolve(signal);
      await release.promise;
      events.push('factory returned');
      return {
        list() { assert.fail('a late interactive factory cannot start a worker'); },
        readPrepared() { assert.fail('a late interactive factory cannot read an envelope'); },
      };
    },
    resolveRoute() { assert.fail('a late interactive factory cannot resolve a route'); },
  } });
  await service.resumeOutbox();
  const signal = await opening.promise;
  setup.setForeground(false);
  const revoked = service.invalidate();
  assert.equal(signal.aborted, true);
  assert.deepEqual(events, []);
  release.resolve();
  await revoked;
  assert.deepEqual(events, ['factory returned', 'store closed']);
});

test('send lease rejects changed pairs and rolls a staged operation back on foreground revocation', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 40);
  const entered = Promise.withResolvers();
  const resume = Promise.withResolvers();
  let staged;
  let invoked = 0;
  const service = setup.start({
    async stage({ store, messageId, signal, requireCurrent }) {
      invoked++;
      assert.equal(signal.aborted, false);
      staged = messageId;
      return store.transaction(async tx => {
        await tx.putState('fixture-outbox', messageId, Buffer.from('queued'));
        entered.resolve(signal);
        await resume.promise;
        assert.equal(requireCurrent(), false);
        return { status: 'staged' };
      });
    },
  });
  const input = { peerId: contact.id, text: 'private' };
  const { sendToken: stale } = await service.conversation({ peerId: contact.id });
  await setup.setFriend(contact, null, true);
  assert.deepEqual(await service.sendConversation({ ...input, token: stale }), { status: 'none' });
  assert.equal(invoked, 0);
  await setup.setFriend(contact, 70);
  const { sendToken: token } = await service.conversation({ peerId: contact.id });
  const pending = service.sendConversation({ ...input, token });
  const signal = await entered.promise;
  const invalidation = service.invalidate();
  assert.equal(signal.aborted, true);
  resume.resolve();
  assert.deepEqual(await pending, { status: 'locked' });
  await invalidation;
  assert.equal(await setup.store.transaction(tx => tx.getState('fixture-outbox', staged)), null);
  assert.deepEqual(await service.sendConversation({ ...input, token }), { status: 'invalid-request' });
});

test('ordinary text staging invalidates typing before the protected writer commits', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 40);
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const events = [];
  const service = setup.start({ async stage({ store, messageId }) {
    return store.transaction(async tx => {
      events.push('writer');
      entered.resolve();
      await release.promise;
      await tx.putState('fixture-priority', messageId, Buffer.of(1));
      return { status: 'staged' };
    });
  } }, undefined, undefined, undefined, undefined, undefined, undefined,
  { text: { begin() { events.push('begin'); return () => events.push('done'); } } });
  assert.equal(service.typingOrdinaryIdle, undefined, 'producer hooks alone cannot qualify live typing');
  assert.equal(service.qualifyTypingOrdinaryIdle, undefined);
  const { sendToken } = await service.conversation({ peerId: contact.id });
  const sent = service.sendConversation({ peerId: contact.id, token: sendToken, text: 'priority' });
  try {
    await entered.promise;
    assert.deepEqual(events, ['begin', 'writer']);
  } finally { release.resolve(); }
  assert.equal((await sent).status, 'queued');
  assert.deepEqual(events, ['begin', 'writer', 'done']);
});

test('typing candidate refuses incomplete stock worker scopes and closes with the profile lease', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 40);
  const service = setup.start({ stage: async () => ({ status: 'unavailable' }) },
    undefined, undefined, undefined, undefined, undefined, undefined, undefined, true);
  assert.equal((await service.conversation({ peerId: contact.id })).status, 'ready');
  assert.equal(service.typingOrdinaryIdle(), false);
  assert.equal(await service.qualifyTypingOrdinaryIdle(), false);
  await service.invalidate();
  assert.equal(service.typingOrdinaryIdle(), false);
  assert.equal(await service.qualifyTypingOrdinaryIdle(), false);
});

test('typing candidate only qualifies one live complete worker lease and loses proof on profile revoke', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 40);
  const deviceId = id('9');
  const getDeviceId = async () => deviceId;
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const messaging = {
    stage: async ({ store }) => store.transaction(async () => {
      entered.resolve();
      await release.promise;
      return { status: 'unavailable' };
    }),
    outbox: { getDeviceId, resolveRoute: async () => null },
    fileOutbox: { getDeviceId, resolveTargets: async () => null },
    interactiveOutbox: { getDeviceId, resolveRoute: async () => null, pageLimit: 1,
      async openOutbox() { return { list: async () => ({ items: [], nextCursor: null }), readPrepared: async () => null,
        hasPendingFromTransaction: async () => false }; } },
    acceptedConsent: { sendReadReceipts: true, authorize: async () => null },
  };
  const storedTransaction = setup.store.transaction.bind(setup.store);
  setup.store.transaction = work => storedTransaction(tx => work({ ...tx, getOutgoing: async () => null }));
  const service = setup.start(messaging, { directory: () => 'media' }, undefined, undefined,
    undefined, undefined, undefined, undefined, true);
  await service.conversation({ peerId: contact.id });
  assert.equal(await service.qualifyTypingOrdinaryIdle(), false, 'startup and quiet interval are not proof');
  let qualified = false;
  for (let attempt = 0; attempt < 30 && !qualified; attempt++) {
    setup.setTime(110_000 + attempt * 2_000);
    await new Promise(resolve => setTimeout(resolve, 5));
    qualified = await service.qualifyTypingOrdinaryIdle();
  }
  assert.equal(qualified, true);
  assert.equal(service.typingOrdinaryIdle(), true);
  const { sendToken } = await service.conversation({ peerId: contact.id });
  const pending = service.sendConversation({ peerId: contact.id, token: sendToken, text: 'ordinary first' });
  try {
    await entered.promise;
    assert.equal(service.typingOrdinaryIdle(), false, 'ordinary stage begins before its protected commit');
    assert.equal(await service.qualifyTypingOrdinaryIdle(), false);
  } finally { release.resolve(); }
  assert.equal((await pending).status, 'unavailable');
  await service.invalidate();
  assert.equal(service.typingOrdinaryIdle(), false);
  assert.equal(await service.qualifyTypingOrdinaryIdle(), false);
});

test('local relationship actions close authorization while preserving archived incoming history', async t => {
  const onBadgeChanged = t.mock.fn();
  const setup = conversationFixture(t, onBadgeChanged);
  const contact = setup.peer();
  const other = setup.peer();
  await setup.setFriend(contact, 10);
  await setup.setFriend(other, 20);
  setup.setMailbox(contact.id, 26);
  const service = setup.start();
  const address = { peerId: contact.id };
  const conversation = await service.conversation(address);
  assert.equal(conversation.status, 'ready');
  assert.ok(conversation.nextCursor && conversation.draftToken);
  assert.deepEqual(await service.blocked({ cursor: null }), { status: 'ready', rows: [], nextCursor: null });
  const inspected = await service.getRelationship(address);
  assert.deepEqual(inspected, { status: 'ready', relationship: 'friends', token: inspected.token });
  assert.match(inspected.token, /^[a-f0-9]{32}$/);
  assert.deepEqual(await service.changeRelationship({ peerId: other.id, action: 'block', token: inspected.token }), { status: 'none' });
  assert.deepEqual(await service.changeRelationship({ ...address, action: 'unblock', token: inspected.token }), { status: 'none' });
  const block = { ...address, action: 'block', token: inspected.token };
  assert.deepEqual(await service.changeRelationship(block), { status: 'updated' });
  assert.deepEqual(await service.changeRelationship(block), { status: 'none' });
  assert.deepEqual(await service.resumeConversation(), { status: 'none' });
  assert.deepEqual(await service.conversation({ ...address, cursor: conversation.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual(await service.saveConversationDraft({ ...address, token: conversation.draftToken, text: 'still private' }),
    { status: 'invalid-request' });
  assert.deepEqual((await service.friends({ cursor: null })).rows, [{ peerId: other.id }]);
  assert.deepEqual((await service.blocked({ cursor: null })).rows, [address]);
  assert.equal((await service.read(address)).items.length, 25);
  const snapshot = await service.readBadgeSnapshot(() => true);
  assert.equal(snapshot.unreadMessages, 0);
  const blocked = await service.getRelationship(address);
  assert.equal(blocked.relationship, 'blocked');
  assert.deepEqual(await service.changeRelationship({ ...address, action: 'unblock', token: blocked.token }), { status: 'updated' });
  assert.deepEqual(await service.getRelationship(address), { status: 'none' });
  assert.deepEqual(await service.blocked({ cursor: null }), { status: 'ready', rows: [], nextCursor: null });
  assert.equal((await service.read(address)).items.length, 25);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(onBadgeChanged.mock.callCount(), 2);
});

test('local block commits signed non-authorizing lifecycle evidence with the protected pair', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const authority = { deviceId, deviceKey, rosterHead: id('9') };
  setup.setLifecycleSigner(async (entry, current) => {
    if (!current()) return null;
    return entry.preview === true ? authority : { ...authority,
      signature: sign(null, lifecycleJournal.closureFrame(entry), privateKey).toString('base64url') };
  });
  const service = setup.start();
  const selected = await service.getRelationship({ peerId: contact.id });
  assert.deepEqual(await service.changeRelationship({ peerId: contact.id, action: 'block', token: selected.token }),
    { status: 'updated' });
  const entries = await setup.store.transaction(tx => lifecycleJournal.readSignedLifecycleClosuresFromTransaction(tx,
    { profileId, deviceId, peerId: contact.id }));
  assert.equal(entries.length, 1);
  assert.equal(entries[0].action, 'block');
  assert.equal(entries[0].pairRevision, 2);
  assert.ok(lifecycleJournal.verifiedEntry(entries[0]));
  assert.equal((await service.getRelationship({ peerId: contact.id })).relationship, 'blocked');
});

test('local offline removal remains available when optional lifecycle signing is unavailable', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  setup.setLifecycleSigner(async () => null);
  const service = setup.start();
  const selected = await service.getRelationship({ peerId: contact.id });
  assert.deepEqual(await service.changeRelationship({ peerId: contact.id, action: 'remove', token: selected.token }),
    { status: 'updated' });
  assert.deepEqual(await service.getRelationship({ peerId: contact.id }), { status: 'none' });
});

test('relationship confirmations follow the exact pair revision and foreground generation', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  const address = { peerId: contact.id };
  await setup.setFriend(contact, 10);
  const service = setup.start();
  assert.deepEqual(await service.getRelationship({ ...address, cursor: null }), { status: 'invalid-request' });
  assert.deepEqual(await service.getRelationship({ peerId: profileId }), { status: 'invalid-request' });
  assert.deepEqual(await service.blocked({}), { status: 'invalid-request' });
  const obsolete = await service.getRelationship(address);
  await setup.setFriend(contact, null);
  await setup.setFriend(contact, 20);
  assert.deepEqual(await service.changeRelationship({ ...address, action: 'remove', token: obsolete.token }), { status: 'none' });
  assert.equal((await service.conversation(address)).status, 'ready');
  const beforeLock = await service.getRelationship(address);
  await service.invalidate();
  assert.deepEqual(await service.changeRelationship({ ...address, action: 'remove', token: beforeLock.token }), { status: 'none' });
  const valid = await service.getRelationship(address);
  assert.deepEqual(await service.changeRelationship({ ...address, action: 'remove', token: valid.token }), { status: 'updated' });
  assert.deepEqual(await service.conversation(address), { status: 'none' });
  assert.deepEqual((await service.blocked({ cursor: null })).rows, []);
});

test('closing a friendship wakes the durable exact Relay revocation and keeps history', { timeout: 5000 }, async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  const other = setup.peer();
  const route = { origin: 'https://relay.pawtalk.net', relayId: id('3'), generationId: id('4'), tlsFingerprint: id('5') };
  const { trackFriendsConsentFromTransaction, listFriendsConsentRevocations } = consentRevocations;
  const offer = (peerProfileId, digest) => ({ localProfileId: profileId, digest, routeExpiresAtMs: 160_000, nowMs: 100_000,
    job: { localDeviceId: id('1'), peerProfileId, peerDeviceId: id('2'), requestId: id('9'), route } });
  await setup.setFriend(contact, 10);
  await setup.setFriend(other, 10);
  setup.setMailbox(contact.id, 1);
  await setup.store.transaction(async tx => {
    assert.equal(await trackFriendsConsentFromTransaction(tx, offer(contact.id, id('6'))), true);
    assert.equal(await trackFriendsConsentFromTransaction(tx, offer(other.id, id('7'))), true);
  });
  const observed = Promise.withResolvers();
  const revoke = t.mock.fn(async input => { observed.resolve(input.context); return false; });
  const service = setup.start({ acceptedConsent: { trackRevocations: true, authorize: async () => null, revoke } });
  const peer = { peerId: contact.id };
  const { token } = await service.getRelationship(peer);
  await nextTurn();
  assert.equal(revoke.mock.callCount(), 0);
  assert.deepEqual(await service.changeRelationship({ ...peer, action: 'remove', token }), { status: 'updated' });
  const context = await observed.promise;
  assert.equal(context.digest, id('6'));
  assert.equal(context.peerProfileId, contact.id);
  assert.deepEqual(await listFriendsConsentRevocations({ storage: setup.store, localProfileId: profileId, nowMs: 100_000 }), [context]);
  assert.equal((await service.read(peer)).items.length, 1);
  assert.equal((await service.getRelationship({ peerId: other.id })).relationship, 'friends');
  await service.close();
});

test('closing a friendship records only its exact temporary episode despite unrelated malformed consent', async t => {
  const { acceptedFriendsEpisode } = await import('../electron/friends-accepted-episode.cjs');
  const { listOutboundFriendsClosuresFromTransaction } = await import('../electron/friends-relationship-closure.cjs');
  const { saveTemporarySiblingRouteFromTransaction, listRetiredTemporarySiblingRoutesFromTransaction } =
    await import('../electron/friends-temporary-sibling-route-store.cjs');
  const setup = conversationFixture(t);
  const contact = setup.peer();
  const room = { serverId: '4'.repeat(32), authorityId: id('1'), relayId: id('2'), generationId: id('3') };
  const localDeviceId = id('4');
  const expiresAtMs = 160_000;
  const pairStore = new FriendsPairStore({ storage: setup.store, localProfileId: profileId });
  await setup.setFriend(contact, 20);
  const { pair } = await pairStore.readPair(profileId, contact.id);
  const episodeId = acceptedFriendsEpisode(pair, profileId, contact.id);
  await setup.store.transaction(async tx => {
    await tx.putState('friends-temp-accepted-consent', profileId, Buffer.from('malformed other route'));
    assert.equal(await saveTemporarySiblingRouteFromTransaction(tx, { storage: setup.store, nowMs: 100_000,
      pair: { friendSinceMs: pair.friendSinceMs, pairRevision: pair.revision },
      verified: { localProfileId: profileId, localDeviceId, peerProfileId: contact.id, peerDeviceId: id('5'), peerRoot: contact.root,
        temporaryRoom: room, rosterHeads: { localRosterHead: id('6'), peerRosterHead: id('7') }, digest: id('8'),
        pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 1)]).toString('base64url'), episodeId,
        siblingRole: 'receiver', sendRevision: 1, receiveRevision: 2, expiresAtMs },
    }), true);
  });
  const wake = t.mock.fn();
  const service = setup.start({ onLocalRelationshipClosed: wake });
  const address = { peerId: contact.id };
  const { token } = await service.getRelationship(address);
  assert.deepEqual(await service.changeRelationship({ ...address, action: 'block', token }), { status: 'updated' });
  const list = temporaryRoom => setup.store.transaction(tx => listOutboundFriendsClosuresFromTransaction(tx,
    { localProfileId: profileId, temporaryRoom, nowMs: 100_000 }));
  assert.deepEqual(await list(room), [{ peerProfileId: contact.id, episodeId, action: 'block', expiresAtMs }]);
  assert.deepEqual(await list({ ...room, generationId: id('9') }), []);
  assert.equal((await setup.store.transaction(tx => listRetiredTemporarySiblingRoutesFromTransaction(tx,
    { storage: setup.store, localProfileId: profileId, localDeviceId, nowMs: 100_000 }))).length, 1);
  const blocked = await service.getRelationship(address);
  assert.deepEqual(await service.changeRelationship({ ...address, action: 'unblock', token: blocked.token }), { status: 'updated' });
  assert.deepEqual(await list(room), [{ peerProfileId: contact.id, episodeId, action: 'remove', expiresAtMs }]);
  assert.equal(wake.mock.callCount(), 2);
});

test('a locally staged relationship change rolls back when its foreground lease is revoked', { timeout: 3000 }, async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  const address = { peerId: contact.id };
  await setup.setFriend(contact, 10);
  const service = setup.start();
  const { token } = await service.getRelationship(address);
  const entered = Promise.withResolvers();
  const released = Promise.withResolvers();
  setup.pairWrite.mock.mockImplementationOnce(async () => {
    entered.resolve();
    await released.promise;
  });
  const pending = service.changeRelationship({ ...address, action: 'block', token });
  await entered.promise;
  const invalidated = service.invalidate();
  released.resolve();
  assert.deepEqual(await pending, { status: 'locked' });
  await invalidated;
  assert.equal((await service.getRelationship(address)).relationship, 'friends');
  assert.deepEqual((await service.blocked({ cursor: null })).rows, []);
});

test('badge scanning reuses a live store and leaves the active slot available to history',
  { timeout: 3000 }, async t => {
    const setup = conversationFixture(t);
    const contact = setup.peer();
    await setup.setFriend(contact, 10);
    setup.setMailbox(contact.id, 3);
    const service = setup.start();
    const historyEntered = Promise.withResolvers();
    const historyDone = Promise.withResolvers();
    setup.page.mock.mockImplementationOnce(async () => {
      historyEntered.resolve();
      await historyDone.promise;
      return { items: [item], nextCursor: null };
    });
    const history = service.conversation({ peerId: contact.id });
    await historyEntered.promise;
    const scanEntered = Promise.withResolvers();
    const scanDone = Promise.withResolvers();
    setup.scanPairs.mock.mockImplementationOnce(async () => {
      scanEntered.resolve();
      await scanDone.promise;
    });
    const scan = service.readBadgeSnapshot(() => true);
    assert.equal(setup.scanPairs.mock.callCount(), 0);
    assert.equal(setup.openStore.mock.callCount(), 1);
    historyDone.resolve();
    assert.equal((await history).status, 'ready');
    await scanEntered.promise;
    const archive = service.read({ peerId: contact.id });
    scanDone.resolve();
    assert.equal((await archive).status, 'ready');
    assert.deepEqual(await scan, { unreadMessages: 3, incomingRequests: 0, expiresAtMs: null, activityRevision: 3 });
    assert.equal(setup.openStore.mock.callCount(), 1);
  });

for (const revoke of [false, true]) {
  test(`foreground history waits for badge startup and ${revoke ? 'stays locked after invalidation' : 'reuses its open store'}`,
    { timeout: 3000 }, async t => {
      const setup = conversationFixture(t);
      const contact = setup.peer();
      await setup.setFriend(contact, 10);
      const service = setup.start();
      const opening = Promise.withResolvers();
      const opened = Promise.withResolvers();
      setup.openStore.mock.mockImplementationOnce(async () => {
        opening.resolve();
        await opened.promise;
        return setup.store;
      });
      const badge = service.readBadgeSnapshot(() => true);
      await opening.promise;
      let settled = false;
      const history = service.conversation({ peerId: contact.id }).then(result => {
        settled = true;
        return result;
      });
      await Promise.resolve();
      assert.equal(settled, false);
      assert.equal(setup.page.mock.callCount(), 0);
      const invalidated = revoke ? service.invalidate() : undefined;
      opened.resolve();
      assert.equal((await history).status, revoke ? 'locked' : 'ready');
      assert.deepEqual(await badge, revoke ? null : {
        unreadMessages: 0, incomingRequests: 0, expiresAtMs: null, activityRevision: 0,
      });
      await invalidated;
      assert.equal(setup.openStore.mock.callCount(), 1);
      if (revoke) assert.equal(setup.page.mock.callCount(), 0);
    });
}

test('a badge reporting missing protected storage does not revoke a waiting explicit initializer', { timeout: 3000 }, async t => {
  const opening = Promise.withResolvers();
  const opened = Promise.withResolvers();
  const setup = fixture(t, {
    async openStore() {
      opening.resolve();
      await opened.promise;
      throw storageError('DM_STORAGE_UNINITIALIZED');
    },
  });
  t.after(() => setup.service.close());
  const badge = setup.service.readBadgeSnapshot(() => true);
  await opening.promise;
  const explicit = setup.service.initialize();
  opened.resolve();
  assert.equal(await badge, null);
  assert.deepEqual(await explicit, { status: 'initialized' });
  assert.equal(setup.initializeStore.mock.callCount(), 1);
});

test('badge scan discards a shared-store result when its predicate or profile changes during the scan',
  { timeout: 3000 }, async t => {
    const setup = conversationFixture(t);
    const contact = setup.peer();
    await setup.setFriend(contact, 10);
    setup.setMailbox(contact.id, 3);
    const service = setup.start();
    let authorized = true;
    assert.equal(await service.readBadgeSnapshot(() => false), null);
    assert.equal(setup.openStore.mock.callCount(), 0);
    setup.scanPairs.mock.mockImplementationOnce(async () => { authorized = false; });
    assert.equal(await service.readBadgeSnapshot(() => authorized), null);
    assert.equal(setup.openStore.mock.callCount(), 1);
    setup.scanPairs.mock.mockImplementationOnce(async () => { setup.switchProfile(); });
    assert.equal(await service.readBadgeSnapshot(() => true), null);
  });

test('opening, resuming, or updating a contact does not initialize missing protected storage', async t => {
  const setup = fixture(t, {
    async openStore() { throw storageError('DM_STORAGE_UNINITIALIZED'); },
  });
  t.after(() => setup.service.close());
  assert.deepEqual(await setup.service.conversation({ peerId }), { status: 'storage-uninitialized' });
  assert.deepEqual(await setup.service.resumeConversation(), { status: 'storage-uninitialized' });
  assert.deepEqual(await setup.service.setContactAlias({ peerId, alias: 'Alias' }), { status: 'storage-uninitialized' });
  assert.deepEqual(await setup.service.setContactFavorite({ peerId, favorite: true }), { status: 'storage-uninitialized' });
  assert.equal(setup.initializeStore.mock.callCount(), 0);
});

test('read receipt preference access validates exact request shape and current friendship', async t => {
  const setup = conversationFixture(t);
  const peer = setup.peer();
  const service = setup.start();
  assert.deepEqual(await service.getReadReceiptPreferences({ peerId: null }), { status: 'ready', mode: 'on', effective: true });
  assert.deepEqual(await service.setReadReceiptPreferences({ peerId: null, mode: 'inherit' }), { status: 'invalid-request' });
  assert.deepEqual(await service.getReadReceiptPreferences({ peerId: peer.id, mode: 'off' }), { status: 'invalid-request' });
  assert.deepEqual(await service.setReadReceiptPreferences({ peerId: peer.id, mode: 'off' }), { status: 'none' });
  await setup.setFriend(peer, 10);
  assert.deepEqual(await service.setReadReceiptPreferences({ peerId: null, mode: 'off' }), { status: 'updated', mode: 'off', effective: false });
  assert.deepEqual(await service.getReadReceiptPreferences({ peerId: peer.id }), { status: 'ready', mode: 'inherit', effective: false });
  assert.deepEqual(await service.setReadReceiptPreferences({ peerId: peer.id, mode: 'on' }), { status: 'updated', mode: 'on', effective: true });
  await setup.setFriend(peer, null, true);
  assert.deepEqual(await service.getReadReceiptPreferences({ peerId: peer.id }), { status: 'none' });
});

test('notification defaults are protected and peer overrides respect the effective global policy', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  const peer = { peerId: contact.id };
  const global = { peerId: null };
  const service = setup.start();
  assert.deepEqual(await service.getNotificationPreferences(global), {
    status: 'ready', preferences: { mode: 'all', preview: 'generic', muteUntilMs: null },
  });
  assert.deepEqual(await service.getNotificationPreferences(peer), {
    status: 'ready',
    preferences: { mode: 'inherit', preview: 'inherit', muteUntilMs: null },
    effective: { mode: 'all', preview: 'generic', muteUntilMs: null },
  });
  const globalResult = await service.setNotificationPreferences({ ...global, mode: 'silent', preview: 'name', mute: 'day' });
  assert.deepEqual(globalResult, {
    status: 'updated', preferences: { mode: 'silent', preview: 'name', muteUntilMs: 86_500_000 },
  });
  const updated = await service.setNotificationPreferences({ ...peer, mode: 'all', preview: 'full', mute: 'hour' });
  assert.deepEqual(updated, {
    status: 'updated',
    preferences: { mode: 'all', preview: 'full', muteUntilMs: 3_700_000 },
    effective: { mode: 'silent', preview: 'full', muteUntilMs: 86_500_000 },
  });
  assert.deepEqual(setup.preferencesWrite.mock.calls.map(call => call.arguments[0]),
    [profileId + '.global', profileId + '.' + contact.id]);
  assert.ok(setup.preferencesWrite.mock.calls.every(call => call.arguments[1].length === 11));
  await service.close();

  const restarted = setup.start();
  assert.deepEqual((await restarted.getNotificationPreferences(peer)).preferences, updated.preferences);
  assert.deepEqual((await restarted.setNotificationPreferences({ ...global, mode: 'off', preview: 'generic', mute: 'keep' })).preferences,
    { mode: 'off', preview: 'generic', muteUntilMs: 86_500_000 });
  assert.equal((await restarted.getNotificationPreferences(peer)).effective.mode, 'off');
  setup.setTime(3_700_000);
  assert.equal((await restarted.getNotificationPreferences(peer)).preferences.muteUntilMs, null);
  assert.equal((await restarted.getNotificationPreferences(peer)).effective.muteUntilMs, 86_500_000);
  setup.setTime(86_500_000);
  const expired = await restarted.getNotificationPreferences(peer);
  assert.equal(expired.effective.muteUntilMs, null);
  assert.deepEqual((await restarted.setNotificationPreferences({ ...peer, mode: 'inherit', preview: 'inherit', mute: 'clear' })).preferences,
    { mode: 'inherit', preview: 'inherit', muteUntilMs: null });

  setup.switchProfile();
  assert.deepEqual((await restarted.getNotificationPreferences(global)).preferences, {
    mode: 'all', preview: 'generic', muteUntilMs: null,
  });
  assert.deepEqual((await restarted.getNotificationPreferences(peer)).effective, {
    mode: 'all', preview: 'generic', muteUntilMs: null,
  });
});

test('marking a native toast does not open or initialize protected history', async t => {
  const { service, openStore, initializeStore } = fixture(t);
  t.after(() => service.close());
  const target = { profileId, peerId, messageId, pairRevision: 1, friendSinceMs: 1000 };
  assert.equal(await service.markNotificationRead(target, () => true), false);
  assert.equal(openStore.mock.callCount(), 0);
  assert.equal(initializeStore.mock.callCount(), 0);
});

test('nontext notification policy checks the exact unread target but offers no OS read action', async t => {
  const unread = t.mock.fn(async () => true);
  const setup = conversationFixture(t, undefined, undefined, { hasUnreadIncomingNotification: unread,
    hasUnreadIncomingText: async () => assert.fail('read action must stay text-only'),
    markIncomingNotificationRead: async () => assert.fail('nontext notification marked a read receipt') });
  const contact = setup.peer();
  await setup.setFriend(contact, 99_000);
  const service = setup.start();
  await service.conversation({ peerId: contact.id });
  const target = { profileId, peerId: contact.id, messageId: id('d'), friendSinceMs: 99_000, pairRevision: 1 };
  for (const kind of ['attachment', 'interactive']) {
    const notice = { ...target, kind };
    assert.deepEqual(await service.readNotificationTarget(notice, true), { silent: false, canMarkRead: false });
    assert.deepEqual(unread.mock.calls.at(-1).arguments, [{ profileId, peerId: contact.id, messageId: notice.messageId, kind }]);
    assert.equal(await service.markNotificationRead(notice, () => true), false);
    assert.equal(await service.readNotificationTarget({ ...notice, pairRevision: 2 }), null);
  }
  unread.mock.mockImplementation(async () => false);
  assert.equal(await service.readNotificationTarget({ ...target, kind: 'attachment' }), null);
  setup.setForeground(false);
  assert.equal(await service.readNotificationTarget({ ...target, kind: 'interactive' }), null);
});

test('notification requests require exact scopes and valid choices and cannot initialize a store', async t => {
  const setup = fixture(t, {
    async openStore() { throw storageError('DM_STORAGE_UNINITIALIZED'); },
  });
  t.after(() => setup.service.close());
  const valid = { peerId: null, mode: 'all', preview: 'generic', mute: 'keep' };
  for (const update of [{ mode: 'inherit' }, { mode: 'normal' }, { preview: 'inherit' }, { preview: null },
    { mute: 1 }, { mute: 'tomorrow' }, { peerId: 'bad-peer' }, { profileId }]) {
    assert.deepEqual(await setup.service.setNotificationPreferences({ ...valid, ...update }), { status: 'invalid-request' });
  }
  assert.deepEqual(await setup.service.getNotificationPreferences({ peerId, mute: 'keep' }), { status: 'invalid-request' });
  assert.equal(setup.openStore.mock.callCount(), 0);
  assert.deepEqual(await setup.service.getNotificationPreferences({ peerId: null }), { status: 'storage-uninitialized' });
  assert.deepEqual(await setup.service.setNotificationPreferences(valid), { status: 'storage-uninitialized' });
  assert.equal(setup.initializeStore.mock.callCount(), 0);
});

test('unknown or invalid notification preference records fail closed and cannot be silently overwritten', async t => {
  const setup = conversationFixture(t);
  const service = setup.start();
  const global = { peerId: null };
  for (const record of [Buffer.from([9]), Buffer.from([1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
    Buffer.from([1, 1, 1, 255, 255, 255, 255, 255, 255, 255, 255])]) {
    setup.writePreferencesRecord(null, record);
    assert.deepEqual(await service.getNotificationPreferences(global), { status: 'unavailable' });
    assert.deepEqual(await service.setNotificationPreferences({ ...global, mode: 'all', preview: 'generic', mute: 'clear' }),
      { status: 'unavailable' });
  }
  assert.equal(setup.preferencesWrite.mock.callCount(), 0);
});

test('a staged notification preference change rolls back when foreground authorization is revoked', { timeout: 3000 }, async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  const service = setup.start();
  const entered = Promise.withResolvers();
  const released = Promise.withResolvers();
  setup.preferencesWrite.mock.mockImplementationOnce(async () => {
    entered.resolve();
    await released.promise;
  });
  const pending = service.setNotificationPreferences({ peerId: contact.id, mode: 'off', preview: 'full', mute: 'hour' });
  await entered.promise;
  const revoked = service.invalidate();
  released.resolve();
  assert.deepEqual(await pending, { status: 'locked' });
  await revoked;
  assert.deepEqual((await service.getNotificationPreferences({ peerId: contact.id })).preferences,
    { mode: 'inherit', preview: 'inherit', muteUntilMs: null });
});

test('writing conversation notification preferences requires a currently confirmed unblocked friend', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  const service = setup.start();
  const update = { peerId: contact.id, mode: 'off', preview: 'generic', mute: 'hour' };
  assert.deepEqual(await service.setNotificationPreferences(update), { status: 'none' });
  await setup.setFriend(contact, 10);
  assert.equal((await service.setNotificationPreferences(update)).status, 'updated');
  await setup.setFriend(contact, null, true);
  assert.deepEqual(await service.setNotificationPreferences({ ...update, mute: 'clear' }), { status: 'none' });
  assert.equal(setup.preferencesWrite.mock.callCount(), 1);
});

test('the latest explicitly opened confirmed conversation is restored for its own profile after restart', async t => {
  const setup = conversationFixture(t);
  const alice = setup.peer();
  const bob = setup.peer();
  await setup.setFriend(alice, 10);
  await setup.setFriend(bob, 20);
  const first = setup.start();
  assert.deepEqual(await first.resumeConversation(), { status: 'none' });
  assert.equal(setup.page.mock.callCount(), 0);
  const old = await first.conversation({ peerId: alice.id });
  assert.equal(old.status, 'ready');
  assert.equal((await first.conversation({ peerId: bob.id })).peerId, bob.id);
  assert.equal((await first.conversation({ peerId: alice.id, cursor: old.nextCursor })).status, 'ready');
  assert.equal((await first.read({ peerId: alice.id })).status, 'ready');
  await first.close();

  const second = setup.start();
  const resumed = await second.resumeConversation();
  assert.deepEqual(resumed, {
    status: 'ready', peerId: bob.id, items: [item], nextCursor: resumed.nextCursor, draftToken: resumed.draftToken,
  });
  assert.match(resumed.draftToken, /^[a-f0-9]{32}$/);
  assert.match(resumed.nextCursor, /^[a-f0-9]{32}$/);
  assert.deepEqual(await second.conversation({ peerId: bob.id, cursor: resumed.nextCursor }),
    { status: 'ready', peerId: bob.id, items: [item], nextCursor: null });
  assert.deepEqual(await second.read({ peerId: bob.id, cursor: resumed.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual(await second.conversation({ peerId: alice.id, cursor: resumed.nextCursor }),
    { status: 'invalid-request' });
  setup.switchProfile();
  assert.deepEqual(await second.resumeConversation(), { status: 'none' });
  assert.deepEqual(await second.conversation({ peerId: bob.id, cursor: resumed.nextCursor }),
    { status: 'invalid-request' });
});

for (const blocked of [true, false]) {
  test(`a ${blocked ? 'blocked' : 'removed'} contact drops out of conversation resume while history remains readable`, async t => {
    const setup = conversationFixture(t);
    const contact = setup.peer();
    await setup.setFriend(contact, 10);
    const service = setup.start();
    const initial = await service.conversation({ peerId: contact.id });
    assert.equal(initial.status, 'ready');
    await setup.setFriend(contact, null, blocked);
    assert.deepEqual(await service.resumeConversation(), { status: 'none' });
    assert.deepEqual(await service.conversation({ peerId: contact.id }), { status: 'none' });
    assert.deepEqual(await service.conversation({ peerId: contact.id, cursor: initial.nextCursor }), { status: 'none' });
    assert.equal(setup.page.mock.callCount(), 1, 'ineligible conversation must never access historical messages');
    assert.equal((await service.read({ peerId: contact.id })).status, 'ready');
    await setup.setFriend(contact, 20);
    assert.deepEqual(await service.resumeConversation(), { status: 'none' });
    assert.deepEqual(await service.conversation({ peerId: contact.id, cursor: initial.nextCursor }),
      { status: 'invalid-request' });
    assert.equal((await service.conversation({ peerId: contact.id })).status, 'ready');
    assert.equal((await service.resumeConversation()).peerId, contact.id);
  });
}

test('invalidating an open conversation during its read suppresses the page and preserves the earlier selection',
  { timeout: 3000 }, async t => {
    const setup = conversationFixture(t);
    const alice = setup.peer();
    const bob = setup.peer();
    await setup.setFriend(alice, 10);
    await setup.setFriend(bob, 20);
    const service = setup.start();
    const initial = await service.conversation({ peerId: alice.id });
    const entered = Promise.withResolvers();
    const release = Promise.withResolvers();
    setup.page.mock.mockImplementationOnce(async () => {
      entered.resolve();
      await release.promise;
      return { items: [item], nextCursor: storageCursor };
    });
    const pending = service.conversation({ peerId: bob.id });
    await entered.promise;
    setup.setForeground(false);
    const invalidation = service.invalidate();
    release.resolve();
    assert.deepEqual(await pending, { status: 'locked' });
    await invalidation;
    setup.setForeground(true);
    assert.equal((await service.resumeConversation()).peerId, alice.id);
    assert.deepEqual(await service.conversation({ peerId: alice.id, cursor: initial.nextCursor }),
      { status: 'invalid-request' });
  });

test('private aliases normalize once, survive a service restart, and are confined to confirmed contacts', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  const service = setup.start();
  const input = { peerId: contact.id, alias: '  Jose\u0301 שלום 🐾  ' };
  const alias = 'José שלום 🐾';
  assert.deepEqual(await service.setContactAlias(input), { status: 'updated', alias });
  assert.deepEqual((await service.friends({})).rows, [{ peerId: contact.id, alias }]);
  assert.equal((await service.conversation({ peerId: contact.id })).alias, alias);
  assert.equal(Object.hasOwn(await service.read({ peerId: contact.id }), 'alias'), false);
  await service.close();

  const restarted = setup.start();
  assert.equal((await restarted.resumeConversation()).alias, alias);
  setup.switchProfile();
  await setup.setFriend(contact, 10);
  assert.deepEqual((await restarted.friends({})).rows, [{ peerId: contact.id }]);
  assert.deepEqual(await restarted.setContactAlias({ ...input, alias: 'Other profile' }),
    { status: 'updated', alias: 'Other profile' });
  setup.switchProfile(profileId);
  assert.equal((await restarted.resumeConversation()).alias, alias);
  assert.deepEqual(await restarted.setContactAlias({ ...input, alias: null }), { status: 'updated', alias: null });
  assert.equal(Object.hasOwn(await restarted.resumeConversation(), 'alias'), false);
  assert.deepEqual((await restarted.friends({})).rows, [{ peerId: contact.id }]);
});

test('independent fingerprint verification requires the exact pinned contact and persists only for the local profile', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  const other = setup.peer();
  await setup.setFriend(contact, 10);
  const service = setup.start();
  const input = { peerId: contact.id, fingerprint: contact.id };
  assert.equal((await service.conversation({ peerId: contact.id })).identityConfirmed, undefined);
  assert.deepEqual(await service.setContactIdentityConfirmation({ ...input, fingerprint: other.id }), { status: 'mismatch' });
  assert.deepEqual(await service.setContactIdentityConfirmation({ ...input, profileId }), { status: 'invalid-request' });
  assert.deepEqual(await service.setContactIdentityConfirmation({ peerId: other.id, fingerprint: other.id }), { status: 'none' });
  assert.equal((await service.conversation({ peerId: contact.id })).identityConfirmed, undefined);
  assert.deepEqual(await service.setContactIdentityConfirmation(input), { status: 'updated', identityConfirmed: true });
  assert.equal((await service.read({ peerId: contact.id })).identityConfirmed, undefined);
  assert.equal((await service.friends({})).rows[0].identityConfirmed, undefined);
  await service.close();

  const restarted = setup.start();
  assert.equal((await restarted.resumeConversation()).identityConfirmed, true);
  setup.switchProfile();
  await setup.setFriend(contact, 10);
  assert.equal((await restarted.conversation({ peerId: contact.id })).identityConfirmed, undefined);
  setup.switchProfile(profileId);
  assert.equal((await restarted.resumeConversation()).identityConfirmed, true);
  assert.deepEqual(await restarted.setContactIdentityConfirmation({ ...input, fingerprint: null }),
    { status: 'updated', identityConfirmed: false });
  assert.equal((await restarted.resumeConversation()).identityConfirmed, undefined);
});

test('opening another friend conversation waits for a pending fingerprint verification', { timeout: 3000 }, async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  const destination = setup.peer();
  await setup.setFriend(contact, 10);
  await setup.setFriend(destination, 11);
  const service = setup.start();
  const entered = Promise.withResolvers();
  const finish = Promise.withResolvers();
  setup.identityConfirmationWrite.mock.mockImplementationOnce(async () => {
    entered.resolve();
    await finish.promise;
  });
  const verification = service.setContactIdentityConfirmation({ peerId: contact.id, fingerprint: contact.id });
  await entered.promise;
  const opening = service.conversation({ peerId: destination.id });
  finish.resolve();
  assert.deepEqual(await verification, { status: 'updated', identityConfirmed: true });
  const destinationPage = await opening;
  assert.equal(destinationPage.status, 'ready');
  assert.equal(destinationPage.peerId, destination.id);
  assert.equal(destinationPage.identityConfirmed, undefined);
});

test('private favorites only project for confirmed contacts, survive restart, and are scoped to the active profile', async t => {
  const setup = conversationFixture(t);
  const alice = setup.peer();
  const bob = setup.peer();
  await setup.setFriend(alice, 10);
  await setup.setFriend(bob, 20);
  const service = setup.start();
  const input = { peerId: alice.id, favorite: true };
  assert.deepEqual(await service.setContactFavorite({ ...input, favorite: 'true' }), { status: 'invalid-request' });
  assert.deepEqual(await service.setContactFavorite({ peerId: alice.id }), { status: 'invalid-request' });
  assert.deepEqual(await service.setContactFavorite({ ...input, profileId }), { status: 'invalid-request' });
  assert.deepEqual(await service.setContactFavorite(input), { status: 'updated', favorite: true });
  assert.deepEqual((await service.friends({})).rows, [{ peerId: alice.id, favorite: true }, { peerId: bob.id }]);
  assert.equal((await service.conversation({ peerId: alice.id })).favorite, true);
  assert.equal(Object.hasOwn(await service.read({ peerId: alice.id }), 'favorite'), false);
  await service.close();

  const restarted = setup.start();
  assert.equal((await restarted.resumeConversation()).favorite, true);
  setup.switchProfile();
  await setup.setFriend(alice, 10);
  assert.deepEqual((await restarted.friends({})).rows, [{ peerId: alice.id }]);
  setup.switchProfile(profileId);
  await setup.setFriend(alice, null, true);
  assert.deepEqual(await restarted.setContactFavorite({ ...input, favorite: false }), { status: 'none' });
  assert.deepEqual((await restarted.friends({})).rows, [{ peerId: bob.id }]);
  assert.deepEqual(await restarted.conversation({ peerId: alice.id }), { status: 'none' });
  await setup.setFriend(alice, 30);
  assert.equal((await restarted.conversation({ peerId: alice.id })).favorite, true);
  assert.deepEqual(await restarted.setContactFavorite({ ...input, favorite: false }), { status: 'updated', favorite: false });
  assert.equal(Object.hasOwn(await restarted.resumeConversation(), 'favorite'), false);
});

test('hiding a chat changes directory and auto-resume only until a newer indexed inbound message', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  setup.setMailbox(contact.id, 2);
  const service = setup.start();
  assert.deepEqual(await service.setContactHidden({ peerId: contact.id, hidden: 'true' }), { status: 'invalid-request' });
  assert.deepEqual(await service.setContactHidden({ peerId: contact.id, hidden: true, profileId }), { status: 'invalid-request' });
  const open = await service.conversation({ peerId: contact.id });
  assert.deepEqual(await service.setContactFavorite({ peerId: contact.id, favorite: true }),
    { status: 'updated', favorite: true });
  assert.deepEqual(await service.saveConversationDraft({ peerId: contact.id, text: 'saved draft', token: open.draftToken }),
    { status: 'saved' });
  assert.deepEqual(await service.setContactHidden({ peerId: contact.id, hidden: true }),
    { status: 'updated', hidden: true });
  assert.deepEqual((await service.friends({})).rows, []);
  assert.deepEqual((await service.friends({ hiddenOnly: true })).rows, [
    { peerId: contact.id, favorite: true, hidden: true, unread: 2 },
  ]);
  assert.deepEqual(await service.resumeConversation(), { status: 'none' });
  assert.deepEqual(await service.readBadgeSnapshot(() => true), {
    unreadMessages: 2, incomingRequests: 0, expiresAtMs: null, activityRevision: 2,
  });
  assert.equal((await service.read({ peerId: contact.id })).items.length, 2);
  assert.equal((await service.search({ peerId: null, query: 'fixture', cursor: null })).items.length, 2);
  const explicit = await service.conversation({ peerId: contact.id });
  assert.equal(explicit.hidden, true);
  assert.equal(explicit.draft, 'saved draft');
  assert.equal(explicit.favorite, true);
  assert.deepEqual(await service.markConversationRead(explicit.readToken), { status: 'marked' });
  assert.equal((await service.friends({ hiddenOnly: true })).rows[0].hidden, true);

  await service.close();
  const restarted = setup.start();
  assert.deepEqual(await restarted.resumeConversation(), { status: 'none' });
  setup.setMailbox(contact.id, 3);
  assert.deepEqual((await restarted.friends({ hiddenOnly: true })).rows, []);
  assert.deepEqual((await restarted.friends({})).rows, [{ peerId: contact.id, favorite: true, unread: 1 }]);
  const resumed = await restarted.resumeConversation();
  assert.equal(resumed.status, 'ready');
  assert.equal(Object.hasOwn(resumed, 'hidden'), false);
  assert.equal(resumed.draft, 'saved draft');
});

test('hidden preference can be cleared and is scoped to the local profile and friendship incarnation', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  const service = setup.start();
  const set = hidden => service.setContactHidden({ peerId: contact.id, hidden });
  assert.deepEqual(await set(true), { status: 'updated', hidden: true });
  setup.switchProfile();
  await setup.setFriend(contact, 10);
  assert.deepEqual((await service.friends({})).rows, [{ peerId: contact.id }]);
  setup.switchProfile(profileId);
  assert.deepEqual((await service.friends({})).rows, []);
  assert.deepEqual(await set(false), { status: 'updated', hidden: false });
  assert.deepEqual((await service.friends({})).rows, [{ peerId: contact.id }]);

  assert.deepEqual(await set(true), { status: 'updated', hidden: true });
  await setup.setFriend(contact, null, true);
  assert.deepEqual(await set(false), { status: 'none' });
  assert.deepEqual((await service.friends({ hiddenOnly: true })).rows, []);
  await setup.setFriend(contact, 20);
  assert.deepEqual((await service.friends({})).rows, [{ peerId: contact.id }]);
});

test('Friends cursor is bound to hidden mode and the mode accepts only explicit true', async t => {
  const setup = conversationFixture(t);
  const service = setup.start();
  const peers = Array.from({ length: 26 }, setup.peer);
  for (const contact of peers) await setup.setFriend(contact, 10);
  for (const contact of peers.slice(13)) {
    assert.deepEqual(await service.setContactHidden({ peerId: contact.id, hidden: true }), { status: 'updated', hidden: true });
  }
  assert.deepEqual(await service.friends({ hiddenOnly: false }), { status: 'invalid-request' });
  assert.deepEqual(await service.requests({ hiddenOnly: true }), { status: 'invalid-request' });
  const visible = await service.friends({});
  const hidden = await service.friends({ hiddenOnly: true });
  assert.match(visible.nextCursor, /^[a-f0-9]{32}$/);
  assert.match(hidden.nextCursor, /^[a-f0-9]{32}$/);
  assert.ok(visible.rows.every(row => !Object.hasOwn(row, 'hidden')));
  assert.ok(hidden.rows.every(row => row.hidden === true));
  assert.deepEqual(await service.friends({ hiddenOnly: true, cursor: visible.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual(await service.friends({ cursor: hidden.nextCursor }), { status: 'invalid-request' });
  assert.equal((await service.friends({ hiddenOnly: true, cursor: hidden.nextCursor })).rows.length, 1);
});

test('a hide staged before foreground revocation rolls back', { timeout: 3000 }, async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  const service = setup.start();
  const entered = Promise.withResolvers();
  const released = Promise.withResolvers();
  setup.hiddenWrite.mock.mockImplementationOnce(async () => {
    entered.resolve();
    await released.promise;
  });
  const pending = service.setContactHidden({ peerId: contact.id, hidden: true });
  await entered.promise;
  const revoked = service.invalidate();
  released.resolve();
  assert.deepEqual(await pending, { status: 'locked' });
  await revoked;
  assert.deepEqual((await service.friends({})).rows, [{ peerId: contact.id }]);
});

test('Friends directory projects only bounded current contact previews and discards a late read after privacy revocation', async t => {
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  let delay = false;
  const readConversationPreview = t.mock.fn(async ({ mayRead }) => {
    assert.equal(mayRead(), true);
    if (delay) { entered.resolve(); await release.promise; }
    return { ...item, direction: 'outgoing', sentAtMs: 500,
      text: 'hello\n**world** ||private spoiler|| \u202e' + '🐾'.repeat(165), deliveryStatus: 'relay-accepted', receiptDigest: id('1') };
  });
  const setup = conversationFixture(t, undefined, undefined, { readConversationPreview });
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  const service = setup.start();
  assert.deepEqual(await service.friends({}), { status: 'ready', rows: [{ peerId: contact.id, preview: {
    text: 'hello world ••• ' + '🐾'.repeat(144) + '…', atMs: 500, deliveryStatus: 'relay-accepted',
  } }], nextCursor: null });
  assert.equal(readConversationPreview.mock.callCount(), 1);
  await service.requests({});
  await service.blocked({ cursor: null });
  assert.equal(readConversationPreview.mock.callCount(), 1);

  delay = true;
  const pending = service.friends({});
  await entered.promise;
  setup.setForeground(false);
  const revocation = service.invalidate();
  release.resolve();
  assert.deepEqual(await pending, { status: 'locked' });
  await revocation;
});

test('online friends pages project only current verified presence, without exposing activity or unbound cursors', async t => {
  const setup = conversationFixture(t);
  const contacts = Array.from({ length: 14 }, () => setup.peer()).sort((left, right) => left.id.localeCompare(right.id));
  for (const contact of contacts) await setup.setFriend(contact, 10);
  const [present, expired, , ...rest] = contacts;
  const secondPage = rest.at(-1);
  const observations = new Map([
    [present.id, { mode: 'available', expiresAtMs: 100_020, lastActivityAtMs: 99_700 }],
    [expired.id, { mode: 'dnd', expiresAtMs: 100_000, lastActivityAtMs: 99_800 }],
    [contacts[2].id, { mode: 'invisible', expiresAtMs: 100_100 }],
    [secondPage.id, { mode: 'away', expiresAtMs: 100_100, lastActivityAtMs: 99_900 }],
  ]);
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  let hold = false;
  const readPresence = t.mock.fn(async input => {
    assert.equal(input.profileId, profileId);
    assert.equal(input.friendSinceMs, 10);
    assert.equal(input.requireCurrent(), true);
    if (hold) { entered.resolve(); await release.promise; }
    return observations.get(input.peerId);
  });
  const service = setup.start({ profileExchange: { readPresence } });
  assert.deepEqual(await service.requests({ onlineOnly: true }), { status: 'invalid-request' });
  assert.deepEqual(await service.friends({ onlineOnly: false }), { status: 'invalid-request' });
  const all = await service.friends({});
  assert.equal(all.rows.length, 12);
  assert.equal((await service.friends({ cursor: all.nextCursor })).rows.length, 2);
  assert.equal(readPresence.mock.callCount(), 0, 'all friends does not read presence');
  const head = await service.friends({ onlineOnly: true });
  assert.deepEqual(head.rows, [{ peerId: present.id, onlineUntilMs: 100_020 }]);
  assert.equal(readPresence.mock.calls.filter(({ arguments: [input] }) => input.expired).length, 1);
  assert.deepEqual(await service.friends({ cursor: head.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual(await service.friends({ onlineOnly: true, cursor: head.nextCursor }),
    { status: 'ready', rows: [{ peerId: secondPage.id, onlineUntilMs: 100_100 }], nextCursor: null });
  setup.setTime(100_020);
  assert.deepEqual((await service.friends({ onlineOnly: true })).rows, []);

  hold = true;
  const pending = service.friends({ onlineOnly: true });
  await entered.promise;
  setup.setForeground(false);
  const revoked = service.invalidate();
  release.resolve();
  assert.deepEqual(await pending, { status: 'locked' });
  await revoked;
});

test('an online page retires exact pulses crossing expiry before reply, including during retirement of another peer', async t => {
  const setup = conversationFixture(t);
  const [first, second, trailing] = Array.from({ length: 3 }, () => setup.peer())
    .sort((left, right) => left.id.localeCompare(right.id));
  for (const contact of [first, second, trailing]) await setup.setFriend(contact, 10);
  const initial = new Map([
    [first.id, { mode: 'available', expiresAtMs: 100_010, lastActivityAtMs: 99_700 }],
    [second.id, { mode: 'away', expiresAtMs: 100_020, lastActivityAtMs: 99_800 }],
  ]);
  const retired = new Map();
  let firstRead = true;
  const service = setup.start({ profileExchange: { async readPresence(input) {
    assert.equal(input.requireCurrent(), true);
    assert.equal(input.profileId, profileId);
    assert.equal(input.friendSinceMs, 10);
    if (input.expired) {
      assert.equal(input.expired.observation, initial.get(input.peerId), 'retirement uses the original verified observation');
      retired.set(input.peerId, input.expired.at);
      if (input.peerId === first.id) setup.setTime(100_020);
      return null;
    }
    if (firstRead && input.peerId === trailing.id) setup.setTime(100_011);
    return retired.has(input.peerId) ? null : initial.get(input.peerId);
  } } });

  assert.deepEqual(await service.friends({ onlineOnly: true }), { status: 'ready', rows: [], nextCursor: null });
  assert.deepEqual([...retired], [[first.id, 100_011], [second.id, 100_020]]);
  firstRead = false;
  setup.setTime(100_001);
  assert.deepEqual(await service.friends({ onlineOnly: true }), { status: 'ready', rows: [], nextCursor: null });
});

test('a local deletion invalidates stale cursors and mark tokens while preserving drafts and private unread coverage', async t => {
  const refresh = t.mock.fn();
  const setup = conversationFixture(t, refresh);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  setup.setMailbox(contact.id, 27);
  const service = setup.start();
  const request = { peerId: contact.id };
  const search = { ...request, query: 'fixture', cursor: null };
  const first = await service.conversation(request);
  const tail = await service.conversation({ ...request, cursor: first.nextCursor });
  const archive = await service.read(request);
  const found = await service.search(search);
  assert.match(tail.readToken, /^[a-f0-9]{32}$/);
  assert.match(archive.nextCursor, /^[a-f0-9]{32}$/);
  assert.match(found.nextCursor, /^[a-f0-9]{32}$/);
  assert.deepEqual(await service.remove({ ...request, messageId: setup.indexedMessageId(27), profileId }),
    { status: 'invalid-request' });
  assert.deepEqual(await service.remove({ ...request, messageId: setup.indexedMessageId(27) }), { status: 'removed' });
  assert.deepEqual(await service.remove({ ...request, messageId: setup.indexedMessageId(1) }), { status: 'removed' });
  assert.equal(refresh.mock.callCount(), 2);
  assert.deepEqual(await service.conversation({ ...request, cursor: first.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual(await service.read({ ...request, cursor: archive.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual(await service.search({ ...search, cursor: found.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual(await service.markConversationRead(tail.readToken), { status: 'invalid-request' });
  assert.deepEqual(await service.saveConversationDraft({ ...request, token: first.draftToken, text: 'still valid' }),
    { status: 'saved' });

  assert.deepEqual((await service.friends({})).rows, [{ ...request, unread: 25 }]);
  assert.deepEqual(await service.readBadgeSnapshot(() => true), {
    unreadMessages: 25, incomingRequests: 0, expiresAtMs: null, activityRevision: 27,
  });
  const fresh = await service.conversation(request);
  const freshTail = await service.conversation({ ...request, cursor: fresh.nextCursor });
  assert.equal(fresh.draft, 'still valid');
  assert.equal(fresh.unreadFrom, 2);
  assert.equal(fresh.items[0].sequence, 26);
  assert.equal(Object.hasOwn(fresh, 'coverage'), false);
  assert.equal(Object.hasOwn(freshTail, 'coverage'), false);
  assert.deepEqual(freshTail.items.map(row => row.sequence), [2]);
  assert.match(freshTail.readToken, /^[a-f0-9]{32}$/);
  assert.deepEqual(await service.markConversationRead(freshTail.readToken), { status: 'marked' });
  assert.deepEqual((await service.friends({})).rows, [request]);
  assert.ok((await service.search(search)).items.every(row => row.sequence !== 27 && row.sequence !== 1));
});

test('a former friend’s retained archive can be removed idempotently and a staged delete rolls back on blur',
  { timeout: 3000 }, async t => {
    const setup = conversationFixture(t);
    const contact = setup.peer();
    await setup.setFriend(contact, 10);
    setup.setMailbox(contact.id, 2);
    const service = setup.start();
    await setup.setFriend(contact, null);
    const request = { peerId: contact.id };
    assert.deepEqual(await service.remove({ ...request, messageId: setup.indexedMessageId(5) }), { status: 'none' });
    assert.deepEqual(await service.remove({ ...request, messageId: setup.indexedMessageId(2) }), { status: 'removed' });
    assert.deepEqual(await service.remove({ ...request, messageId: setup.indexedMessageId(2) }), { status: 'removed' });
    const entered = Promise.withResolvers();
    const released = Promise.withResolvers();
    setup.removalWrite.mock.mockImplementationOnce(async () => {
      entered.resolve();
      await released.promise;
    });
    const pending = service.remove({ ...request, messageId: setup.indexedMessageId(1) });
    await entered.promise;
    setup.setForeground(false);
    const revoked = service.invalidate();
    released.resolve();
    assert.deepEqual(await pending, { status: 'locked' });
    await revoked;
    setup.setForeground(true);
    assert.deepEqual((await service.read(request)).items.map(row => row.sequence), [1]);
  });

test('clearing one conversation preserves local preferences and draft authorization while invalidating old history views', async t => {
  const changed = t.mock.fn();
  const setup = conversationFixture(t, changed);
  const contact = setup.peer();
  const other = setup.peer();
  await setup.setFriend(contact, 10);
  await setup.setFriend(other, 10);
  setup.setMailbox(contact.id, 27);
  setup.setMailbox(other.id, 1);
  const service = setup.start();
  const scope = { peerId: contact.id };
  const first = await service.conversation(scope);
  const tail = await service.conversation({ ...scope, cursor: first.nextCursor });
  const found = await service.search({ ...scope, query: 'fixture', cursor: null });
  assert.match(tail.readToken, /^[a-f0-9]{32}$/);
  assert.match(found.nextCursor, /^[a-f0-9]{32}$/);
  assert.deepEqual(await service.setContactFavorite({ ...scope, favorite: true }), { status: 'updated', favorite: true });
  assert.deepEqual(await service.setContactHidden({ ...scope, hidden: true }), { status: 'updated', hidden: true });
  assert.deepEqual(await service.clear({ ...scope, profileId }), { status: 'invalid-request' });
  assert.deepEqual(await service.clear(scope), { status: 'cleared' });
  assert.equal(changed.mock.callCount(), 1);
  assert.deepEqual(await service.conversation({ ...scope, cursor: first.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual(await service.search({ ...scope, query: 'fixture', cursor: found.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual(await service.markConversationRead(tail.readToken), { status: 'invalid-request' });
  assert.deepEqual(await service.saveConversationDraft({ ...scope, token: first.draftToken, text: 'draft after clear' }),
    { status: 'saved' });
  assert.deepEqual((await service.read(scope)).items, []);
  assert.deepEqual((await service.search({ ...scope, query: 'fixture', cursor: null })).items, []);
  assert.deepEqual((await service.friends({ hiddenOnly: true })).rows, [{ ...scope, favorite: true, hidden: true }]);
  assert.deepEqual((await service.read({ peerId: other.id })).items.map(row => row.sequence), [1]);
  assert.deepEqual(await service.readBadgeSnapshot(() => true), {
    unreadMessages: 1, incomingRequests: 0, expiresAtMs: null, activityRevision: 28,
  });
  assert.equal((await service.conversation(scope)).draft, 'draft after clear');
  await setup.setFriend(contact, null);
  assert.deepEqual(await service.clear(scope), { status: 'cleared' });
});

test('private bookmark pagination is peer-scoped and invalidates only that peer on set, delete or clear', async t => {
  const setup = conversationFixture(t);
  const first = setup.peer();
  const second = setup.peer();
  await setup.setFriend(first, 10);
  setup.setMailbox(first.id, 27);
  setup.setMailbox(second.id, 27);
  const service = setup.start();
  const opened = await service.conversation({ peerId: first.id });
  assert.deepEqual(await service.saveConversationDraft({ peerId: first.id, token: opened.draftToken, text: 'keep draft' }),
    { status: 'saved' });
  const set = (peerId, sequence, bookmarked) =>
    service.setBookmark({ peerId, messageId: setup.indexedMessageId(sequence), bookmarked });
  const list = (peerId, cursor = null) => service.bookmarks({ peerId, cursor });
  assert.deepEqual(await service.setBookmark({ peerId: first.id, messageId: setup.indexedMessageId(1), bookmarked: 1 }),
    { status: 'invalid-request' });
  assert.deepEqual(await service.bookmarks({ peerId: first.id }), { status: 'invalid-request' });
  for (const peerId of [first.id, second.id]) {
    for (let sequence = 1; sequence <= 27; sequence++) {
      assert.deepEqual(await set(peerId, sequence, true), { status: 'updated', bookmarked: true });
    }
  }
  assert.deepEqual(await set(first.id, 88, true), { status: 'none' });
  const before = await list(first.id);
  const unaffected = await list(second.id);
  assert.equal(before.items.length, 25);
  assert.ok(before.items.every(row => row.bookmarked === true));
  assert.match(before.nextCursor, /^[a-f0-9]{32}$/);
  assert.deepEqual(await list(second.id, before.nextCursor), { status: 'invalid-request' });
  assert.deepEqual(await service.read({ peerId: first.id, cursor: before.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual((await list(first.id, before.nextCursor)).items.map(row => row.sequence), [2, 1]);
  const timeline = await service.read({ peerId: first.id });
  assert.equal(timeline.items[0].bookmarked, true);
  assert.deepEqual(await set(first.id, 27, false), { status: 'updated', bookmarked: false });
  assert.deepEqual(await list(first.id, before.nextCursor), { status: 'invalid-request' });
  assert.equal((await list(second.id, unaffected.nextCursor)).items.length, 2);
  assert.equal((await service.read({ peerId: first.id, cursor: timeline.nextCursor })).status, 'ready');
  assert.equal((await service.read({ peerId: first.id })).items[0].bookmarked, undefined);
  assert.equal((await service.friends({})).rows[0].unread, 27);
  assert.equal((await service.resumeConversation()).draft, 'keep draft');
  const current = await list(first.id);
  assert.deepEqual(await service.remove({ peerId: first.id, messageId: setup.indexedMessageId(2) }), { status: 'removed' });
  assert.deepEqual(await list(first.id, current.nextCursor), { status: 'invalid-request' });
  assert.deepEqual(await set(first.id, 2, true), { status: 'none' });
  assert.deepEqual(await service.clear({ peerId: first.id }), { status: 'cleared' });
  assert.deepEqual((await list(first.id)).items, []);
  assert.equal((await list(second.id)).items.length, 25);
  await service.invalidate();
  assert.deepEqual(await list(second.id, unaffected.nextCursor), { status: 'invalid-request' });
});

test('outgoing bookmarks keep their direction through the guarded history service', async t => {
  const localStore = {
    transaction: callback => callback({
      setIncomingBookmark(input) {
        assert.deepEqual(input, { profileId, peerId, messageId, bookmarked: true, outgoing: true });
        return true;
      },
      listIncomingBookmarks(input) {
        assert.equal(input.peerId, peerId);
        if (input.cursor === null) return { items: [{ ...item, bookmarked: true }], nextCursor: 'outgoing:' };
        assert.equal(input.cursor, 'outgoing:');
        return { items: [{ ...item, sequence: null, direction: 'outgoing', sentAtMs: 42, bookmarked: true }], nextCursor: null };
      },
    }),
    async close() {},
  };
  const { service } = fixture(t, { openStore: async () => localStore });
  const update = { peerId, messageId, bookmarked: true };
  assert.deepEqual(await service.setBookmark({ ...update, direction: 'both' }), { status: 'invalid-request' });
  assert.deepEqual(await service.setBookmark({ ...update, direction: 'outgoing' }), { status: 'updated', bookmarked: true });
  const first = await service.bookmarks({ peerId, cursor: null });
  assert.equal(first.items[0].direction, undefined);
  assert.match(first.nextCursor, /^[a-f0-9]{32}$/);
  assert.deepEqual(await service.bookmarks({ peerId: otherPeerId, cursor: first.nextCursor }), { status: 'invalid-request' });
  const second = await service.bookmarks({ peerId, cursor: first.nextCursor });
  assert.deepEqual(second, { status: 'ready',
    items: [{ ...item, sequence: null, direction: 'outgoing', sentAtMs: 42, bookmarked: true }], nextCursor: null });
});

for (const revoke of [false, true]) {
  test(`archive navigation waits for clear and ${revoke ? 'rejects its revoked epoch' : 'observes the cleared state'}`,
    { timeout: 3000 }, async t => {
      const setup = conversationFixture(t);
      const contact = setup.peer();
      await setup.setFriend(contact, 10);
      setup.setMailbox(contact.id, 2);
      const service = setup.start();
      const scope = { peerId: contact.id };
      const staged = Promise.withResolvers();
      const released = Promise.withResolvers();
      setup.clearWrite.mock.mockImplementationOnce(async () => {
        staged.resolve();
        await released.promise;
      });
      const clearing = service.clear(scope);
      await staged.promise;
      let settled = false;
      const navigation = service.read(scope).then(result => { settled = true; return result; });
      await Promise.resolve();
      assert.equal(settled, false);
      const invalidated = revoke ? service.invalidate() : undefined;
      released.resolve();
      assert.deepEqual(await clearing, { status: revoke ? 'locked' : 'cleared' });
      assert.deepEqual(await navigation, revoke ? { status: 'locked' } : { status: 'ready', items: [], nextCursor: null });
      await invalidated;
      if (revoke) assert.equal((await service.read(scope)).items.length, 2);
    });
}

test('the private badge activity revision is rechecked before returning a snapshot', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  const service = setup.start();
  let permit = true;
  setup.activityRead.mock.mockImplementationOnce(async () => {
    permit = false;
    return 10;
  });
  assert.equal(await service.readBadgeSnapshot(() => permit), null);
  assert.equal(setup.activityRead.mock.callCount(), 1);
});

test('drafts preserve exact private text, survive a restart, and project only for the initial page', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  const other = setup.peer();
  await setup.setFriend(contact, 10);
  await setup.setFriend(other, 20);
  const first = setup.start();
  const opened = await first.conversation({ peerId: contact.id });
  const text = '  private draft canary\r\n  🐾\t ';
  assert.match(opened.draftToken, /^[a-f0-9]{32}$/);
  assert.equal(Object.hasOwn(opened, 'draft'), false);
  assert.deepEqual(await first.saveConversationDraft({ peerId: other.id, token: opened.draftToken, text }),
    { status: 'invalid-request' });
  const save = { peerId: contact.id, token: opened.draftToken, text };
  assert.deepEqual(await first.saveConversationDraft(save), { status: 'saved' });
  const page = await first.conversation({ peerId: contact.id, cursor: opened.nextCursor });
  for (const value of [page, await first.read({ peerId: contact.id }), await first.friends({}), await first.requests({})]) {
    assert.doesNotMatch(JSON.stringify(value), /private draft canary|draftToken/);
  }
  await first.close();

  const restarted = setup.start();
  const restored = await restarted.resumeConversation();
  assert.equal(restored.draft, text);
  const reopened = await restarted.conversation({ peerId: contact.id });
  assert.notEqual(reopened.draftToken, restored.draftToken);
  const delayed = { ...save, token: restored.draftToken, text: 'stale editor' };
  assert.deepEqual(await restarted.saveConversationDraft(delayed), { status: 'invalid-request' });
  assert.equal(reopened.draft, text);
  assert.deepEqual(await restarted.saveConversationDraft({ ...save, token: reopened.draftToken, text: '' }),
    { status: 'saved' });
  assert.equal(Object.hasOwn(await restarted.resumeConversation(), 'draft'), false);
});

test('draft input is bounded by UTF-16 length and rejects malformed Unicode and extra fields', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  const service = setup.start();
  const { draftToken: token } = await service.conversation({ peerId: contact.id });
  const input = { peerId: contact.id, token };
  for (const text of ['x'.repeat(4097), '🐾'.repeat(2049), '\ud800', '\udc00', 123]) {
    assert.deepEqual(await service.saveConversationDraft({ ...input, text }), { status: 'invalid-request' });
  }
  assert.deepEqual(await service.saveConversationDraft({ ...input, text: 'valid', draft: true }), { status: 'invalid-request' });
  assert.equal(setup.draftWrite.mock.callCount(), 0);
  const text = '🐾'.repeat(2048);
  assert.deepEqual(await service.saveConversationDraft({ ...input, text }), { status: 'saved' });
  assert.equal((await service.resumeConversation()).draft, text);
});

test('rapid draft edits coalesce oldest pending text and navigation observes the newest committed edit', { timeout: 3000 }, async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  const other = setup.peer();
  await setup.setFriend(contact, 10);
  await setup.setFriend(other, 20);
  const service = setup.start();
  const { draftToken: otherToken } = await service.conversation({ peerId: other.id });
  const { draftToken: token } = await service.conversation({ peerId: contact.id });
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  setup.draftWrite.mock.mockImplementationOnce(async () => {
    entered.resolve();
    await release.promise;
  });
  const save = text => service.saveConversationDraft({ peerId: contact.id, token, text });
  const first = save('first');
  await entered.promise;
  const replaced = save('pending then replaced');
  const last = save('latest pending input');
  const navigation = service.conversation({ peerId: contact.id });
  try {
    assert.deepEqual(await replaced, { status: 'superseded' });
    assert.deepEqual(await service.saveConversationDraft({ peerId: other.id, token: otherToken, text: 'different peer' }),
      { status: 'busy' });
    assert.equal(setup.draftWrite.mock.callCount(), 1);
  } finally {
    release.resolve();
  }
  assert.deepEqual(await first, { status: 'saved' });
  assert.deepEqual(await last, { status: 'saved' });
  assert.equal((await navigation).draft, 'latest pending input');
  assert.equal(setup.draftWrite.mock.callCount(), 2);
});

test('drafts arriving while another history operation is active are queued before subsequent navigation', { timeout: 3000 }, async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  const service = setup.start();
  const { draftToken: token } = await service.conversation({ peerId: contact.id });
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  setup.page.mock.mockImplementationOnce(async () => {
    entered.resolve();
    await release.promise;
    return { items: [item], nextCursor: null };
  });
  const existing = service.read({ peerId: contact.id });
  await entered.promise;
  const saved = service.saveConversationDraft({ peerId: contact.id, token, text: 'queued behind archive' });
  const navigation = service.resumeConversation();
  release.resolve();
  assert.equal((await existing).status, 'ready');
  assert.deepEqual(await saved, { status: 'saved' });
  assert.equal((await navigation).draft, 'queued behind archive');
});

test('drafts and editor tokens do not transfer between profiles or renewed friendships', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  const service = setup.start();
  const { draftToken: token } = await service.conversation({ peerId: contact.id });
  const save = { peerId: contact.id, token, text: 'old friendship and owner' };
  assert.deepEqual(await service.saveConversationDraft(save), { status: 'saved' });
  await setup.setFriend(contact, null, true);
  assert.deepEqual(await service.saveConversationDraft(save), { status: 'none' });
  await setup.setFriend(contact, 20);
  assert.deepEqual(await service.saveConversationDraft(save), { status: 'none' });
  const renewed = await service.conversation({ peerId: contact.id });
  assert.equal(Object.hasOwn(renewed, 'draft'), false);
  setup.switchProfile();
  await setup.setFriend(contact, 20);
  const other = await service.conversation({ peerId: contact.id });
  assert.equal(Object.hasOwn(other, 'draft'), false);
  assert.deepEqual(await service.saveConversationDraft({ ...save, token: renewed.draftToken }),
    { status: 'invalid-request' });
});

test('invalidation drops pending draft text and rolls back a staged draft', { timeout: 3000 }, async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  const service = setup.start();
  const { draftToken: token } = await service.conversation({ peerId: contact.id });
  const save = text => service.saveConversationDraft({ peerId: contact.id, token, text });
  assert.deepEqual(await save('committed before blur'), { status: 'saved' });
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  setup.draftWrite.mock.mockImplementationOnce(async () => {
    entered.resolve();
    await release.promise;
  });
  const active = save('staged before blur');
  await entered.promise;
  const queued = save('pending before blur');
  const waiting = service.resumeConversation();
  setup.setForeground(false);
  const invalidated = service.invalidate();
  try {
    assert.deepEqual(await queued, { status: 'locked' });
    setup.setForeground(true);
  } finally {
    release.resolve();
  }
  assert.deepEqual(await active, { status: 'locked' });
  assert.deepEqual(await waiting, { status: 'locked' });
  await invalidated;
  assert.equal((await service.resumeConversation()).draft, 'committed before blur');
  assert.equal(setup.draftWrite.mock.callCount(), 2);
  assert.deepEqual(await save('late old editor'), { status: 'invalid-request' });
});

for (const revoke of [false, true]) {
  test(`Requests waits for the Friends rank scan and ${revoke ? 'rejects a stale foreground epoch' : 'then loads normally'}`,
    { timeout: 3000 }, async t => {
      const setup = conversationFixture(t);
      const contact = setup.peer();
      await setup.setFriend(contact, 10);
      const service = setup.start();
      const scanning = Promise.withResolvers();
      const resume = Promise.withResolvers();
      setup.scanPairs.mock.mockImplementationOnce(async () => {
        scanning.resolve();
        await resume.promise;
      });
      const friends = service.friends({});
      await scanning.promise;
      let settled = false;
      const requests = service.requests({}).then(result => {
        settled = true;
        return result;
      });
      await Promise.resolve();
      assert.equal(settled, false);
      const invalidated = revoke ? service.invalidate() : undefined;
      resume.resolve();
      assert.equal((await friends).status, revoke ? 'locked' : 'ready');
      assert.deepEqual(await requests, revoke ? { status: 'locked' } : { status: 'ready', rows: [], nextCursor: null });
      await invalidated;
    });
}

test('alias requests strictly bound raw input and accept the 64-code-point NFC boundary', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  const service = setup.start();
  for (const alias of ['', '  ', '\tTab', 'Ends on newline\n', 'C1\u0085',
    'Separator\u2028', 'Separator\u2029', 'Bidi\u202e', 'Bidi\u2067', '\uD800', ' 🐾'.repeat(65),
    ' '.repeat(512) + 'A', undefined, 123]) {
    assert.deepEqual(await service.setContactAlias({ peerId: contact.id, alias }), { status: 'invalid-request' });
  }
  assert.deepEqual(await service.setContactAlias({ peerId: contact.id, alias: 'Name', profileId }),
    { status: 'invalid-request' });
  assert.deepEqual(await service.setContactAlias({ peerId: profileId, alias: 'Self' }), { status: 'invalid-request' });
  assert.equal(setup.aliasWrite.mock.callCount(), 0);
  assert.deepEqual(await service.setContactAlias({ peerId: contact.id, alias: '🐾'.repeat(64) }),
    { status: 'updated', alias: '🐾'.repeat(64) });
  assert.deepEqual(await service.setContactAlias({ peerId: contact.id, alias: 'e\u0301'.repeat(64) }),
    { status: 'updated', alias: 'é'.repeat(64) });
});

for (const blocked of [true, false]) {
  test(`a ${blocked ? 'blocked' : 'removed'} contact cannot update or reveal its existing alias`, async t => {
    const setup = conversationFixture(t);
    const contact = setup.peer();
    const service = setup.start();
    const input = { peerId: contact.id, alias: 'Nickname' };
    assert.deepEqual(await service.setContactAlias(input), { status: 'none' });
    await setup.setFriend(contact, 10);
    assert.equal((await service.setContactAlias(input)).status, 'updated');
    await setup.setFriend(contact, null, blocked);
    assert.deepEqual(await service.setContactAlias({ ...input, alias: null }), { status: 'none' });
    assert.deepEqual(await service.setContactAlias({ ...input, alias: 'Changed' }), { status: 'none' });
    assert.deepEqual((await service.friends({})).rows, []);
    assert.deepEqual(await service.conversation({ peerId: contact.id }), { status: 'none' });
    await setup.setFriend(contact, 20);
    assert.equal((await service.conversation({ peerId: contact.id })).alias, input.alias);
  });
}

test('malformed stored aliases are omitted and can be replaced by an authorized contact update', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  const service = setup.start();
  for (const record of [Buffer.from([0xff]), Buffer.from(' e '), Buffer.from('e\u0301'), Buffer.alloc(257, 0x61)]) {
    setup.writeAliasRecord(contact.id, record);
    assert.deepEqual((await service.friends({})).rows, [{ peerId: contact.id }]);
    const conversation = await service.conversation({ peerId: contact.id });
    assert.equal(conversation.status, 'ready');
    assert.equal(Object.hasOwn(conversation, 'alias'), false);
  }
  assert.deepEqual(await service.setContactAlias({ peerId: contact.id, alias: 'Updated' }),
    { status: 'updated', alias: 'Updated' });
  assert.equal((await service.resumeConversation()).alias, 'Updated');
});

for (const reason of ['profile change', 'foreground revocation']) {
  test(`an alias staged before ${reason} rolls back and returns no private data`, { timeout: 3000 }, async t => {
    const setup = conversationFixture(t);
    const contact = setup.peer();
    await setup.setFriend(contact, 10);
    const service = setup.start();
    const entered = Promise.withResolvers();
    const finish = Promise.withResolvers();
    setup.aliasWrite.mock.mockImplementationOnce(async () => {
      entered.resolve();
      await finish.promise;
    });
    const pending = service.setContactAlias({ peerId: contact.id, alias: 'Staged' });
    await entered.promise;
    try {
      assert.deepEqual(await service.resumeConversation(), { status: 'busy' });
      if (reason === 'profile change') setup.switchProfile();
      else setup.setForeground(false);
    } finally {
      finish.resolve();
    }
    assert.deepEqual(await pending, { status: 'locked' });
    setup.setForeground(true);
    setup.switchProfile(profileId);
    assert.deepEqual((await service.friends({})).rows, [{ peerId: contact.id }]);
  });
}

test('marking requires coverage across pages and leaves messages arriving after the snapshot unread', async t => {
  const onBadgeChanged = t.mock.fn();
  const setup = conversationFixture(t, onBadgeChanged);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  setup.setMailbox(contact.id, 53);
  const service = setup.start();
  const request = { peerId: contact.id };
  assert.deepEqual((await service.friends({})).rows, [{ peerId: contact.id, unread: 53 }]);
  const head = await service.conversation(request);
  assert.equal(head.items[0].sequence, 53);
  assert.equal(head.items.at(-1).sequence, 29);
  assert.equal(head.unreadFrom, 1);
  assert.equal(head.readToken, undefined);
  assert.deepEqual(await service.markConversationRead(head.nextCursor), { status: 'invalid-request' });
  assert.equal(onBadgeChanged.mock.callCount(), 0);
  setup.setMailbox(contact.id, 54);
  const middle = await service.conversation({ ...request, cursor: head.nextCursor });
  assert.equal(middle.items.at(-1).sequence, 4);
  assert.equal(middle.unreadFrom, 1);
  assert.equal(middle.readToken, undefined);
  assert.equal((await service.read(request)).unreadFrom, undefined);
  const tail = await service.conversation({ ...request, cursor: middle.nextCursor });
  assert.equal(tail.items.at(-1).sequence, 1);
  assert.equal(tail.unreadFrom, 1);
  assert.match(tail.readToken, /^[a-f0-9]{32}$/);
  assert.deepEqual(await service.conversation({ ...request, cursor: tail.readToken }), { status: 'invalid-request' });
  assert.deepEqual(await service.markConversationRead(tail.readToken), { status: 'marked' });
  assert.deepEqual(await service.markConversationRead(tail.readToken), { status: 'marked' });
  assert.deepEqual(setup.markWrite.mock.calls.map(call => call.arguments), [[53]]);
  assert.deepEqual((await service.friends({})).rows, [{ peerId: contact.id, unread: 1 }]);
  const resumed = await service.resumeConversation();
  assert.equal(resumed.unreadFrom, 54);
  assert.match(resumed.readToken, /^[a-f0-9]{32}$/);
  assert.deepEqual(await service.markConversationRead(resumed.readToken), { status: 'marked' });
  assert.equal(onBadgeChanged.mock.callCount(), 3);
  assert.deepEqual((await service.friends({})).rows, [{ peerId: contact.id }]);
});

test('missing indexed unread sequence prevents a read token even when later pages reach unreadFrom', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  setup.setMailbox(contact.id, 30, [7]);
  const service = setup.start();
  const first = await service.conversation({ peerId: contact.id });
  assert.equal(first.unreadFrom, 1);
  assert.equal(first.readToken, undefined);
  const tail = await service.conversation({ peerId: contact.id, cursor: first.nextCursor });
  assert.equal(tail.items.at(-1).sequence, 1);
  assert.equal(tail.unreadFrom, 1);
  assert.equal(tail.readToken, undefined);
  assert.equal(setup.markWrite.mock.callCount(), 0);
});

test('read tokens lose authority on blocked and reconfirmed friendships, profile changes, and invalidation', async t => {
  const setup = conversationFixture(t);
  const contact = setup.peer();
  await setup.setFriend(contact, 10);
  setup.setMailbox(contact.id, 1);
  const service = setup.start();
  const first = await service.conversation({ peerId: contact.id });
  assert.match(first.readToken, /^[a-f0-9]{32}$/);
  await setup.setFriend(contact, null, true);
  assert.deepEqual(await service.markConversationRead(first.readToken), { status: 'none' });
  await setup.setFriend(contact, 20);
  assert.deepEqual(await service.markConversationRead(first.readToken), { status: 'none' });
  const second = await service.conversation({ peerId: contact.id });
  assert.notEqual(second.readToken, first.readToken);
  setup.switchProfile();
  assert.deepEqual(await service.markConversationRead(second.readToken), { status: 'invalid-request' });
  assert.equal(setup.markWrite.mock.callCount(), 0);
  setup.switchProfile(profileId);
  const remaining = await service.resumeConversation();
  assert.equal(remaining.unreadFrom, 1);
  await service.invalidate();
  assert.deepEqual(await service.markConversationRead(remaining.readToken), { status: 'invalid-request' });
});

test('foreground loss rolls back a staged mark and leaves the unread boundary intact',
  { timeout: 3000 }, async t => {
    const onBadgeChanged = t.mock.fn();
    const setup = conversationFixture(t, onBadgeChanged);
    const contact = setup.peer();
    await setup.setFriend(contact, 10);
    setup.setMailbox(contact.id, 1);
    const service = setup.start();
    const first = await service.conversation({ peerId: contact.id });
    const entered = Promise.withResolvers();
    const finish = Promise.withResolvers();
    setup.markWrite.mock.mockImplementationOnce(async () => {
      entered.resolve();
      await finish.promise;
    });
    const pending = service.markConversationRead(first.readToken);
    await entered.promise;
    setup.setForeground(false);
    const revoked = service.invalidate();
    finish.resolve();
    assert.deepEqual(await pending, { status: 'locked' });
    await revoked;
    assert.equal(onBadgeChanged.mock.callCount(), 0);
    setup.setForeground(true);
    assert.deepEqual((await service.friends({})).rows, [{ peerId: contact.id, unread: 1 }]);
  });

test('alternate device actions use the current conversation, exact recovery anchor and originating document', async t => {
  const setup = conversationFixture(t);
  const friend = setup.peer();
  const other = setup.peer();
  const anchorDigest = id('8');
  const deviceId = id('7');
  await setup.setFriend(friend, 40);
  await setup.setFriend(other, 41);
  let foreground = true;
  const list = t.mock.fn(async scope => {
    assert.equal(scope.anchorDigest, anchorDigest);
    assert.equal(scope.requireCurrent(), true);
    return { anchorDigest, deviceIds: [deviceId], expiresAtMs: 101000,
      authority: { localRosterHead: id('1'), peerRosterHead: id('2'), grantId: 'test', grantRevision: 1 } };
  });
  const request = t.mock.fn(async (scope, selected) => {
    assert.equal(scope.requireCurrent(), true);
    assert.equal(selected.deviceId, deviceId);
    assert.equal(selected.anchorDigest, anchorDigest);
    return true;
  });
  const service = setup.start({
    async stage({ onAlternateAnchor }) {
      onAlternateAnchor(anchorDigest);
      return { status: 'signal-recovery-required' };
    },
    alternateDevices: { list, request },
  });
  const peerId = friend.id;
  const opened = await service.conversation({ peerId });
  await service.saveConversationDraft({ peerId, token: opened.draftToken, text: 'draft kept' });
  assert.deepEqual(await service.sendConversation({ peerId, token: opened.sendToken, text: 'draft kept' }),
    { status: 'signal-recovery-required' });
  assert.deepEqual(await service.listAlternateDevices({ peerId: other.id, token: opened.sendToken }, () => true),
    { status: 'unavailable' });
  const query = { peerId, token: opened.sendToken };
  const response = await service.listAlternateDevices(query, () => foreground);
  assert.equal(response.status, 'ready');
  assert.deepEqual(Object.keys(response.devices[0]).sort(), ['label', 'token']);
  assert.equal(response.devices[0].label, '••• ' + deviceId.slice(0, 8).toUpperCase());
  assert.match(response.devices[0].token, /^[a-f0-9]{32}$/);
  assert.equal(list.mock.callCount(), 1);
  assert.equal(request.mock.callCount(), 0);

  const selected = { peerId, token: response.devices[0].token };
  assert.deepEqual(await service.requestAlternateDevice({ ...selected, peerId: other.id }, () => true), { status: 'unavailable' });
  foreground = false;
  assert.deepEqual(await service.requestAlternateDevice(selected, () => true), { status: 'locked' });
  assert.equal(request.mock.callCount(), 0);
  const renewed = await service.listAlternateDevices(query, () => true);
  assert.deepEqual(await service.requestAlternateDevice({ peerId, token: renewed.devices[0].token }, () => true),
    { status: 'requested' });
  assert.deepEqual(await service.requestAlternateDevice({ peerId, token: renewed.devices[0].token }, () => true),
    { status: 'unavailable' });
  assert.equal(request.mock.callCount(), 1);
  assert.equal((await service.conversation({ peerId })).draft, 'draft kept');
});

test('alternate invitation acceptance stays in the selected friend and document, with one in-flight action', async t => {
  const setup = conversationFixture(t);
  const friend = setup.peer();
  const other = setup.peer();
  await setup.setFriend(friend, 40);
  await setup.setFriend(other, 41);
  const peerId = friend.id;
  const recipientToken = Object.freeze({});
  const expiresAtMs = 101000;
  let documentCurrent = true;
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const accept = t.mock.fn(async input => {
    assert.strictEqual(input.token, recipientToken);
    assert.equal(input.peerId, peerId);
    assert.equal(input.requireCurrent(), true);
    entered.resolve();
    await release.promise;
    return { status: 'ready', digest: id('9') };
  });
  const invalidate = t.mock.fn();
  const list = t.mock.fn(async input => {
    assert.equal(input.peerId, peerId);
    assert.ok(Number.isSafeInteger(input.expectedPairRevision));
    assert.equal(input.requireCurrent(), true);
    return { status: 'ready', items: [
      { token: recipientToken, peerDeviceId: id('a'), expiresAtMs, ticket: id('b'), authorized: true },
      { token: Object.freeze({}), peerDeviceId: id('c'), expiresAtMs: 1 },
    ] };
  });
  const factory = t.mock.fn(() => ({ invalidate, list, accept }));
  const service = setup.start({ stage: async () => ({ status: 'unavailable' }), openAlternateConsentReceiver: factory });
  const opened = await service.conversation({ peerId });
  const conversation = { peerId, token: opened.sendToken };
  const invite = result => ({ peerId, token: result.items[0].token });
  const first = await service.listAlternateInvitations(conversation, () => documentCurrent);
  assert.deepEqual(first, { status: 'ready', items: [{ label: '••• AAAAAAAA', token: first.items[0].token, authorized: true }] });
  assert.match(first.items[0].token, /^[a-f0-9]{32}$/);
  assert.equal(accept.mock.callCount(), 0);
  assert.deepEqual(await service.acceptAlternateInvitation({ ...invite(first), peerId: other.id }, () => true), { status: 'unavailable' });
  documentCurrent = false;
  assert.deepEqual(await service.acceptAlternateInvitation(invite(first), () => true), { status: 'locked' });
  const current = await service.listAlternateInvitations(conversation, () => true);
  const accepted = service.acceptAlternateInvitation(invite(current), () => true);
  await entered.promise;
  assert.deepEqual(await service.acceptAlternateInvitation(invite(current), () => true), { status: 'unavailable' });
  release.resolve();
  assert.deepEqual(await accepted, { status: 'accepted' });
  assert.deepEqual(await service.acceptAlternateInvitation(invite(current), () => true), { status: 'unavailable' });
  await service.conversation({ peerId: other.id });
  assert.equal(invalidate.mock.callCount(), 1);
  assert.equal(factory.mock.callCount(), 1);
  assert.equal(list.mock.callCount(), 2);
  assert.equal(accept.mock.callCount(), 1);
});

test('alternate confirmation worker advances both durable roles and drains on lock', { timeout: 5000 }, async t => {
  const setup = conversationFixture(t);
  const friend = setup.peer();
  await setup.setFriend(friend, 40);
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const events = [];
  t.after(() => release.resolve());
  const timeline = t.mock.fn();
  setup.store.close = async () => { events.push('store closed'); };
  const service = setup.start({
    openAlternateConsentWorker: () => ({
      async advance(scope) {
        assert.equal(scope.peerId, friend.id);
        assert.equal(scope.requireCurrent(), true);
        events.push('recipient checked');
        throw new Error('temporary recipient route failure');
      },
      invalidate() { events.push('recipient closed'); },
    }),
    alternateDevices: {
      async advance(scope) {
        assert.equal(scope.peerId, friend.id);
        assert.equal(scope.requireCurrent(), true);
        assert.notEqual(scope.storage, setup.store);
        events.push('initiator checked');
        entered.resolve(scope);
        await release.promise;
        assert.equal(scope.requireCurrent(), false);
        return { committed: 1 };
      },
    },
  }, undefined, timeline);
  await service.resumeOutbox();
  const scope = await entered.promise;
  setup.setForeground(false);
  const closed = service.invalidate();
  assert.equal(scope.signal.aborted, true);
  assert.deepEqual(events, ['recipient checked', 'initiator checked', 'recipient closed']);
  release.resolve();
  await closed;
  assert.deepEqual(events, ['recipient checked', 'initiator checked', 'recipient closed', 'store closed']);
  assert.equal(timeline.mock.callCount(), 0);
});

test('addressed send uses a fresh exact intent and preserves the ordinary conversation send token', async t => {
  const setup = conversationFixture(t);
  const friend = setup.peer();
  const other = setup.peer();
  await setup.setFriend(friend, 40);
  await setup.setFriend(other, 41);
  const target = { deviceId: id('7'), digest: id('8'), expiresAtMs: 101000 };
  const scope = t.mock.fn(async input => {
    assert.equal(input.peerId, friend.id);
    assert.equal(input.requireCurrent(), true);
    return target;
  });
  const ordinary = t.mock.fn(async () => ({ status: 'signal-recovery-required' }));
  let loseReply = true;
  let originalDocument = true;
  const addressed = t.mock.fn(async input => {
    assert.deepEqual(input.target, target);
    assert.equal(input.peerId, friend.id);
    assert.equal(input.text, 'fresh draft');
    assert.equal(input.requireCurrent(), true);
    await input.store.transaction(() => assert.equal(input.requireCurrent(), true));
    if (loseReply) throw new Error('staging response lost');
    return { status: 'staged' };
  });
  const service = setup.start({ stage: ordinary, stageAlternate: addressed, alternateDevices: { listSendTarget: scope } });
  const peerId = friend.id;
  const opened = await service.conversation({ peerId });
  const request = { peerId, token: opened.sendToken, text: 'fresh draft' };
  await service.saveConversationDraft({ peerId, token: opened.draftToken, text: request.text });
  assert.deepEqual(await service.sendConversation(request), { status: 'signal-recovery-required' });
  const ordinaryMessageId = ordinary.mock.calls[0].arguments[0].messageId;
  const choice = await service.listAlternateSendTarget({ peerId, token: opened.sendToken }, () => originalDocument);
  assert.deepEqual(choice, { status: 'ready', label: '••• 77777777', token: choice.token });
  assert.notEqual(choice.token, opened.sendToken);
  assert.deepEqual(await service.listAlternateSendTarget({ peerId, token: opened.sendToken }, () => originalDocument), choice);
  assert.equal(addressed.mock.callCount(), 0);
  assert.deepEqual(await service.sendAlternateText(request, () => true), { status: 'invalid-request' });
  const explicit = { ...request, token: choice.token };
  assert.deepEqual(await service.sendConversation(explicit), { status: 'invalid-request' });
  assert.deepEqual(await service.sendAlternateText({ ...explicit, peerId: other.id }, () => true), { status: 'invalid-request' });
  assert.deepEqual(await service.sendAlternateText(explicit, () => false), { status: 'locked' });
  assert.deepEqual(await service.sendAlternateText(explicit, () => true), { status: 'unavailable' });
  assert.notEqual(addressed.mock.calls[0].arguments[0].messageId, ordinaryMessageId);

  originalDocument = false;
  assert.deepEqual(await service.sendAlternateText(explicit, () => true), { status: 'unavailable' });
  const reopened = await service.conversation({ peerId });
  assert.equal(reopened.draft, request.text);
  const next = await service.listAlternateSendTarget({ peerId, token: reopened.sendToken }, () => true);
  assert.notEqual(next.token, choice.token);
  loseReply = false;
  const queued = await service.sendAlternateText({ ...explicit, token: next.token }, () => true);
  assert.deepEqual(queued, { status: 'queued', messageId: addressed.mock.calls[0].arguments[0].messageId,
    sendToken: reopened.sendToken });
  assert.equal(addressed.mock.calls[1].arguments[0].messageId, queued.messageId);
  assert.deepEqual(await service.sendAlternateText({ ...explicit, token: next.token }, () => true), queued);
  await service.saveConversationDraft({ peerId, token: reopened.draftToken, text: '' });
  assert.deepEqual(await service.sendAlternateText({ ...explicit, token: next.token }, () => true), { status: 'invalid-request' });
  assert.equal(addressed.mock.callCount(), 2);
  assert.equal(ordinary.mock.callCount(), 1);
});

test('cold addressed retry recovers the exact committed message and empty draft acknowledges it', async t => {
  const committed = new Set();
  const setup = conversationFixture(t, undefined, undefined, {
    hasCommittedOutgoingIntent: async ({ messageId }) => committed.has(messageId),
  });
  const friend = setup.peer();
  const peerId = friend.id;
  await setup.setFriend(friend, 40);
  const target = { deviceId: id('3'), digest: id('5'), expiresAtMs: 102000 };
  const stageAlternate = t.mock.fn(async ({ messageId }) => {
    committed.add(messageId);
    return { status: 'staged' };
  });
  const stage = t.mock.fn(async () => ({ status: 'unavailable' }));
  const messaging = { stage, stageAlternate,
    alternateDevices: { listSendTarget: async () => target } };
  async function sendDraft(service) {
    const view = await service.conversation({ peerId });
    const choice = await service.listAlternateSendTarget({ peerId, token: view.sendToken }, () => true);
    return { view, result: await service.sendAlternateText({ peerId, token: choice.token, text: 'same text' }, () => true) };
  }
  const first = setup.start(messaging);
  const opened = await first.conversation({ peerId });
  await first.saveConversationDraft({ peerId, token: opened.draftToken, text: 'same text' });
  const sent = await sendDraft(first);
  assert.equal(sent.result.status, 'queued');
  await first.close();

  const second = setup.start(messaging);
  const beforeRetry = await second.conversation({ peerId });
  assert.deepEqual(await second.sendConversation({ peerId, token: beforeRetry.sendToken, text: 'same text' }),
    { status: 'recovered', sendToken: beforeRetry.sendToken, messageId: sent.result.messageId });
  assert.equal(stage.mock.callCount(), 0, 'ordinary Send must not duplicate the addressed copy');
  const recovered = await sendDraft(second);
  assert.equal(recovered.view.draft, 'same text');
  assert.equal(recovered.result.messageId, sent.result.messageId);
  assert.equal(stageAlternate.mock.callCount(), 1);
  await second.saveConversationDraft({ peerId, token: recovered.view.draftToken, text: '' });
  const next = await sendDraft(second);
  assert.equal(next.result.status, 'queued');
  assert.notEqual(next.result.messageId, sent.result.messageId);
  assert.equal(stageAlternate.mock.callCount(), 2);
});

test('addressed send recovers the exact earlier ordinary queue before preparing a new copy', async t => {
  const committed = new Set();
  const setup = conversationFixture(t, undefined, undefined, {
    hasCommittedOutgoingIntent: async ({ messageId }) => committed.has(messageId),
  });
  const friend = setup.peer();
  const peerId = friend.id;
  await setup.setFriend(friend, 40);
  const stageAlternate = t.mock.fn(async () => ({ status: 'staged' }));
  const ordinary = t.mock.fn(async () => { throw new Error('ordinary queue result is unknown'); });
  const service = setup.start({ stage: ordinary, stageAlternate,
    alternateDevices: { listSendTarget: async () => ({ deviceId: id('3'), digest: id('5'), expiresAtMs: 102000 }) } });
  const view = await service.conversation({ peerId });
  const request = { peerId, token: view.sendToken, text: 'same text' };
  assert.deepEqual(await service.sendConversation(request), { status: 'unavailable' });
  const oldId = ordinary.mock.calls[0].arguments[0].messageId;
  committed.add(oldId);
  const choice = await service.listAlternateSendTarget({ peerId, token: view.sendToken }, () => true);
  assert.deepEqual(await service.sendAlternateText({ ...request, token: choice.token }, () => true),
    { status: 'recovered', sendToken: view.sendToken, messageId: oldId });
  assert.equal(stageAlternate.mock.callCount(), 0);
});

test('Relay diagnostics use the current draft capability without starting an ordinary send', { timeout: 5000 }, async t => {
  const setup = conversationFixture(t);
  setup.store.listIncomingConversations = async () => ({ peers: [], nextCursor: null });
  const friend = setup.peer();
  const other = setup.peer();
  await setup.setFriend(friend, 40);
  await setup.setFriend(other, 41);
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  t.after(() => release.resolve());
  const view = { status: 'ready', currentRoute: 'https://relay.pawtalk.net', backupRoute: null,
    availability: 'reachable', roundTripMs: 18, pendingTexts: 2, preparedPackets: 1 };
  let calls = 0;
  const inspect = t.mock.fn(async scope => {
    assert.equal(scope.peerId, friend.id);
    assert.equal(scope.friendSinceMs, 40);
    assert.equal(scope.requireCurrent(), true);
    assert.equal(await scope.storage.transaction(scope.readAmbiguousIntent), false);
    if (++calls === 2) {
      entered.resolve(scope);
      await release.promise;
    }
    return { ...view, internal: 'private internal data' };
  });
  const service = setup.start(undefined, undefined, undefined, inspect);
  const opened = await service.conversation({ peerId: friend.id });
  const request = { peerId: friend.id, token: opened.draftToken };
  assert.equal(opened.sendToken, undefined);
  assert.equal(inspect.mock.callCount(), 0);
  assert.deepEqual(await service.relayDiagnostics({ ...request, peerId: other.id }, () => true), { status: 'unavailable' });
  assert.deepEqual(await service.relayDiagnostics(request, () => true), view);
  const reading = service.relayDiagnostics(request, () => true);
  const running = await entered.promise;
  assert.deepEqual(await service.relayDiagnostics(request, () => true), { status: 'unavailable' });
  assert.equal((await service.list({})).status, 'ready');
  assert.equal(running.requireCurrent(), false);
  assert.equal(running.signal.aborted, true);
  release.resolve();
  assert.deepEqual(await reading, { status: 'locked' });
  assert.deepEqual(await service.relayDiagnostics(request, () => true), { status: 'unavailable' });
});

test('Relay readiness projects only an ambiguous addressed intent status after a lost writer response', async t => {
  const setup = conversationFixture(t);
  const friend = setup.peer();
  await setup.setFriend(friend, 40);
  const routeView = { status: 'ready', currentRoute: 'https://relay.pawtalk.net', backupRoute: 'https://backup.pawtalk.net',
    availability: 'unverified', roundTripMs: null, pendingTexts: 0, preparedPackets: 0 };
  const inspect = async scope => {
    const key = scope.profileId + '.' + scope.peerId;
    const raw = Buffer.from(JSON.stringify({ targetDigest: id('5'), messageId: id('6'), contentDigest: id('7'),
      textDigest: id('8'), friendSinceMs: scope.friendSinceMs, pairRevision: scope.pairRevision }));
    await scope.storage.transaction(tx => tx.putState('friends-alt-text-intent', key, raw));
    assert.equal(await scope.storage.transaction(scope.readAmbiguousIntent), true);
    return { ...routeView, newTextReadiness: { primary: 'unverified', standby: 'locally-authorized',
      pairMatch: 'unconfirmed', existing: 'ambiguous' },
      secret: 'must not reach renderer' };
  };
  const service = setup.start(undefined, undefined, undefined, inspect);
  const opened = await service.conversation({ peerId: friend.id });
  const view = await service.relayDiagnostics({ peerId: friend.id, token: opened.draftToken }, () => true);
  assert.deepEqual(view, { ...routeView,
    newTextReadiness: { primary: 'unverified', standby: 'locally-authorized',
      pairMatch: 'unconfirmed', existing: 'ambiguous' } });
});

test('Relay selection probe needs a current friendship, strips diagnostics details, and rejects a late response', async t => {
  const setup = conversationFixture(t);
  const friend = setup.peer();
  const stranger = setup.peer();
  await setup.setFriend(friend, 40);
  const route = { origin: 'https://relay.pawtalk.net', relayId: 'b'.repeat(64),
    generationId: 'c'.repeat(64), tlsFingerprint: 'd'.repeat(64) };
  let current = true;
  let revoke = false;
  const inspect = t.mock.fn(async scope => {
    assert.equal(scope.peerId, friend.id);
    assert.equal(scope.friendSinceMs, 40);
    assert.deepEqual(scope.expectedRoute, route);
    assert.equal(scope.requireCurrent(), true);
    if (revoke) current = false;
    return { status: 'ready', currentRoute: route.origin, pendingTexts: 2, preparedPackets: 1,
      availability: 'reachable', roundTripMs: 18 };
  });
  const service = setup.start(undefined, undefined, undefined, inspect);
  const probe = peerId => service.probeRelaySelection({ peerId, route }, () => current);
  assert.deepEqual(await probe(stranger.id), { status: 'unavailable' });
  assert.equal(inspect.mock.callCount(), 0);
  assert.deepEqual(await probe(friend.id), { status: 'ready', availability: 'reachable', roundTripMs: 18 });
  revoke = true;
  assert.deepEqual(await probe(friend.id), { status: 'locked' });
  assert.equal(inspect.mock.callCount(), 2);
});

test('backup Relay send token is bound to the conversation and route with its own exact queued intent', async t => {
  const committed = new Set();
  const setup = conversationFixture(t, undefined, undefined, {
    hasCommittedOutgoingIntent: async ({ messageId }) => committed.has(messageId),
  });
  const friend = setup.peer();
  const peerId = friend.id;
  await setup.setFriend(friend, 40);
  const target = { deviceId: id('3'), digest: id('5'), expiresAtMs: 102000, localDeviceId: id('4'),
    route: { relayId: id('7'), generationId: id('8'), origin: 'https://standby.pawtalk.net:9443', tlsFingerprint: id('9') } };
  let validDocument = true;
  const stage = t.mock.fn(async () => ({ status: 'unavailable' }));
  const stageStandby = t.mock.fn(async input => {
    assert.equal(input.target.authorizationDigest, target.digest);
    assert.deepEqual(input.target.route, target.route);
    assert.equal(input.target.localDeviceId, target.localDeviceId);
    assert.equal(input.target.deviceId, target.deviceId);
    await input.store.transaction(() => {
      assert.equal(input.requireCurrent(), true);
      committed.add(input.messageId);
    });
    throw new Error('writer response lost after staging');
  });
  const stageAlternate = t.mock.fn(async () => ({ status: 'unavailable' }));
  const service = setup.start({ stage, stageStandby, stageAlternate,
    standbyText: { listSendTarget: async () => target },
    alternateDevices: { listSendTarget: async () => target } });
  const opened = await service.conversation({ peerId });
  const text = 'message for the backup Relay';
  await service.saveConversationDraft({ peerId, token: opened.draftToken, text });
  const input = { peerId, token: opened.sendToken };
  const discover = () => service.listStandbySendTarget(input, () => validDocument);
  const first = await discover();
  assert.deepEqual(first, { status: 'ready', token: first.token, label: 'standby.pawtalk.net:9443' });
  assert.equal((await service.listAlternateSendTarget(input, () => true)).status, 'ready');
  assert.deepEqual(await service.sendAlternateText({ peerId, token: first.token, text }, () => true), { status: 'invalid-request' });
  validDocument = false;
  assert.deepEqual(await service.sendStandbyText({ peerId, token: first.token, text }, () => true), { status: 'unavailable' });
  validDocument = true;
  const choice = await discover();
  const send = { peerId, token: choice.token, text };
  const delivered = await service.sendStandbyText(send, () => true);
  assert.equal(delivered.status, 'queued');
  assert.equal(delivered.sendToken, opened.sendToken);
  assert.deepEqual(await service.sendStandbyText(send, () => true), { ...delivered, status: 'queued' });
  const ordinary = await service.sendConversation({ ...input, text });
  assert.equal(ordinary.status, 'recovered');
  assert.equal(ordinary.messageId, delivered.messageId);
  assert.equal(stage.mock.callCount(), 0);
  assert.equal(stageAlternate.mock.callCount(), 0);
  assert.equal(stageStandby.mock.callCount(), 1);
  assert.deepEqual(await service.saveConversationDraft({ peerId, token: opened.draftToken, text: '' }), { status: 'saved' });
  assert.deepEqual(await service.sendStandbyText(send, () => true), { status: 'invalid-request' });
});

test('ordinary send retains A until a protected opt-in and a classified pre-prepare timeout authorize exact B staging', async t => {
  for (const [enabled, technicalTimeout, existing, expectedRoute] of [
    [false, true, 'clear', 'primary'], ['corrupt', true, 'clear', 'primary'], [true, false, 'clear', 'primary'],
    [true, true, 'ambiguous', 'primary'], [true, true, 'clear', 'standby'],
  ]) {
    await t.test(`${enabled}:${technicalTimeout}:${existing}`, async inner => {
      const setup = conversationFixture(inner, undefined, undefined, {
        async hasCommittedOutgoingIntent() { return false; },
      });
      const friend = setup.peer();
      await setup.setFriend(friend, 40);
      if (enabled) await setup.store.transaction(tx => relayPolicy.setFriendsRelayAutoRouteFromTransaction(tx, profileId, true));
      if (enabled === 'corrupt') await setup.store.transaction(tx => tx.putState('friends-relay-auto-route', profileId, Buffer.from([1, 2])));
      const selected = [];
      const stage = inner.mock.fn(async input => {
        selected.push('primary');
        await input.store.transaction(tx => tx.putState('fixture-route', input.messageId, Buffer.from('primary')));
        return { status: 'staged' };
      });
      const stageExactNewText = inner.mock.fn(async (input, target) => {
        assert.equal(target.deviceId, id('5'));
        assert.equal(await input.store.transaction(input.verifyLocal), true);
        selected.push('standby');
        await input.store.transaction(tx => tx.putState('fixture-route', input.messageId, Buffer.from('standby')));
        return { status: 'staged' };
      });
      const observed = inner.mock.fn(async () => ({ status: 'ready', availability: 'unavailable',
        issue: 'relay-unavailable', ...(technicalTimeout && { technicalTimeout: true }),
        newTextReadiness: { existing } }));
      const service = setup.start({ stage, autoStandbyTextQualification: true,
        standbyText: { listSendTarget: async () => ({ deviceId: id('5') }), stageExactNewText } },
      undefined, undefined, observed);
      const { sendToken } = await service.conversation({ peerId: friend.id });
      const result = await service.sendConversation({ peerId: friend.id, token: sendToken, text: 'exact fresh text' });
      assert.equal(result.status, 'queued');
      assert.deepEqual(selected, [expectedRoute]);
      assert.equal(observed.mock.callCount(), enabled === true ? 1 : 0);
      assert.deepEqual(await setup.store.transaction(tx => tx.getState('fixture-route', result.messageId)), Buffer.from(expectedRoute));
    });
  }
});

test('corrupt persisted effective route fails closed before any ordinary packet preparation', async t => {
  const setup = conversationFixture(t, undefined, undefined, { async hasCommittedOutgoingIntent() { return false; } });
  const friend = setup.peer();
  await setup.setFriend(friend, 40);
  await setup.store.transaction(async tx => {
    await relayPolicy.setFriendsRelayAutoRouteFromTransaction(tx, profileId, true);
    await tx.putState('friends-relay-auto-route-state', profileId + '.' + friend.id, Buffer.from('{broken'));
  });
  const stage = t.mock.fn(async () => ({ status: 'staged' }));
  const service = setup.start({ stage, autoStandbyTextQualification: true,
    standbyText: { listSendTarget: async () => null, stageExactNewText: async () => ({ status: 'unavailable' }) } },
  undefined, undefined, async () => ({ status: 'ready', availability: 'unavailable', technicalTimeout: true,
    newTextReadiness: { existing: 'clear' } }));
  const { sendToken } = await service.conversation({ peerId: friend.id });
  assert.deepEqual(await service.sendConversation({ peerId: friend.id, token: sendToken, text: 'fresh text' }),
    { status: 'unavailable' });
  assert.equal(stage.mock.callCount(), 0);
});
