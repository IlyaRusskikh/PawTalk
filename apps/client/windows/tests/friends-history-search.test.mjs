import assert from 'node:assert/strict';
import test from 'node:test';
import history from '../electron/friends-history-service.cjs';

const { createFriendsHistoryService } = history;
const id = digit => digit.repeat(64);
const profileId = id('a');
const peer = id('b');
const otherPeer = id('c');
const defaultFilters = { fromMs: null, toMs: null, linksOnly: false };
const incoming = { messageId: id('1'), text: 'Received https://pawtalk.invalid/example', sequence: 1, receivedAtMs: 120 };
const outgoing = { messageId: id('2'), text: 'Sent https://pawtalk.invalid/example', sequence: null, sentAtMs: 130, direction: 'outgoing' };
const pagination = values => ({ items: values, nextCursor: null });

function setup(t, perPeer) {
  const conventional = t.mock.fn(async ({ peerId }) => pagination((perPeer.get(peerId) ?? []).filter(item => item.direction === undefined)));
  const timelines = t.mock.fn(async ({ peerId, cursor, limit, localOnly }) => {
    assert.equal(localOnly, true);
    const rows = (perPeer.get(peerId) ?? []).slice(cursor ? Number(cursor.before) : 0);
    const nextCursor = rows.length > limit ? { phase: 'timeline', before: String(limit).padStart(16, '0') } : null;
    return { items: rows.slice(0, limit), nextCursor };
  });
  const tx = {
    readIncomingHistory: conventional,
    readConversationTimeline: timelines,
    async listIncomingConversations({ cursor, limit }) {
      const peers = [...perPeer.keys()].filter(peerId => perPeer.get(peerId).some(item => item.direction === undefined))
        .sort().reverse().filter(peerId => cursor === null || peerId < cursor);
      return { peers: peers.slice(0, limit), nextCursor: peers.length > limit ? peers[limit - 1] : null };
    },
    async listFriendsPairPeers(owner, before, limit) {
      assert.equal(owner, profileId);
      return [...perPeer.keys()].sort().reverse().filter(peerId => !before || peerId < before).slice(0, limit);
    },
  };
  const store = { transaction: async callback => callback(tx), async close() {} };
  const service = createFriendsHistoryService({ readIdentity: async () => ({ profileId }),
    openStore: async () => store, mayRead: () => true, now: () => 200 });
  t.after(() => service.close());
  return { conventional, timelines, service };
}

test('sender filter uses the trusted profile and preserves an addressed conversation, dates and links', async t => {
  const { service, conventional, timelines } = setup(t, new Map([[peer, [incoming, outgoing]], [otherPeer, [outgoing]]]));
  const search = (senderId, peerId = null, options = {}) => service.search({ peerId, query: '', cursor: null,
    filters: { ...defaultFilters, ...options, senderId } });

  const sender = await search(profileId);
  assert.deepEqual(sender.items, [otherPeer, peer].map(peerId => ({ ...outgoing, peerId })));
  assert.equal(sender.nextCursor, null);
  assert.deepEqual((await search(profileId, peer, { linksOnly: true, fromMs: 129, toMs: 131 })).items, [{ ...outgoing, peerId: peer }]);
  assert.deepEqual((await search(profileId, peer, { fromMs: 100, toMs: 129 })).items, []);
  assert.deepEqual((await search(peer)).items, [{ ...incoming, peerId: peer }]);
  assert.equal(conventional.mock.calls.at(-1).arguments[0].peerId, peer);
  const reads = conventional.mock.callCount() + timelines.mock.callCount();
  assert.deepEqual(await search(otherPeer, peer), { status: 'ready', items: [], nextCursor: null });
  assert.equal(conventional.mock.callCount() + timelines.mock.callCount(), reads);
  assert.deepEqual((await service.search({ peerId: peer, query: '', cursor: null,
    filters: { ...defaultFilters, incomingOnly: true } })).items, [{ ...incoming, peerId: peer }]);
});

test('sender selection belongs to the opaque cursor and rejects mixed legacy filters', async t => {
  const outgoingRows = Array.from({ length: 21 }, (_, i) => ({ ...outgoing, messageId: i.toString(16).padStart(64, '0') }));
  const { service } = setup(t, new Map([[peer, outgoingRows]]));
  const firstRequest = { peerId: peer, query: '', cursor: null, filters: { ...defaultFilters, senderId: profileId } };
  const first = await service.search(firstRequest);
  assert.equal(first.items.length, 20);
  assert.match(first.nextCursor, /^[a-f0-9]{32}$/);
  assert.deepEqual(await service.search({ ...firstRequest, cursor: first.nextCursor,
    filters: { ...defaultFilters, senderId: peer } }), { status: 'invalid-request' });
  const next = await service.search({ ...firstRequest, cursor: first.nextCursor });
  assert.deepEqual(next, { status: 'ready', items: [{ ...outgoingRows.at(-1), peerId: peer }], nextCursor: null });
  assert.deepEqual(await service.search({ ...firstRequest, filters: { ...firstRequest.filters, incomingOnly: true } }),
    { status: 'invalid-request' });
});

test('attachment filters compose with local text, dates and exact sender, and bind the cursor', async t => {
  const photo = { ...incoming, text: 'Beach.png', attachment: { name: 'Beach.png', bytes: 10, mediaType: 'image/png', kind: 'image' } };
  const video = { ...outgoing, text: 'Beach.mp4', attachment: { name: 'Beach.mp4', bytes: 12, mediaType: 'video/mp4', kind: 'video' } };
  const file = { ...outgoing, messageId: id('3'), text: 'Beach.zip',
    attachment: { name: 'Beach.zip', bytes: 14, mediaType: 'application/zip', kind: 'file' } };
  const plain = { ...outgoing, messageId: id('4'), text: 'Beach.png' };
  const photos = Array.from({ length: 21 }, (_, index) => ({ ...photo, sequence: index + 1,
    messageId: (100 + index).toString(16).padStart(64, '0') }));
  const { service } = setup(t, new Map([[peer, [video, file, plain]], [otherPeer, photos]]));
  const search = (attachmentKind, options = {}) => service.search({ peerId: null, query: '', cursor: null,
    ...options, filters: { ...defaultFilters, attachmentKind, ...options.filters } });
  assert.deepEqual((await search('video', { query: 'beach', filters: { senderId: profileId, fromMs: 129 } })).items,
    [{ peerId: peer, direction: 'outgoing', sequence: null, messageId: video.messageId, text: video.text, sentAtMs: 130 }]);
  assert.deepEqual((await search('file')).items.map(item => item.messageId), [file.messageId]);
  assert.deepEqual((await search('video', { filters: { senderId: peer } })).items, []);
  assert.deepEqual((await search('video', { filters: { linksOnly: true } })).items, []);
  const first = await search('image');
  assert.equal(first.items.length, 20);
  assert.ok(first.items.every(item => item.peerId === otherPeer && !Object.hasOwn(item, 'attachment')));
  assert.deepEqual(await search('video', { cursor: first.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual((await search('image', { cursor: first.nextCursor })).items.map(item => item.messageId), [photos.at(-1).messageId]);
  for (const invalid of ['Image', 'voice', '', null, undefined, ['image']]) {
    assert.deepEqual(await search(invalid), { status: 'invalid-request' });
  }
  assert.deepEqual(await search('image', { filters: { mediaType: 'image/png' } }), { status: 'invalid-request' });
});
