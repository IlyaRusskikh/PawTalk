import assert from 'node:assert/strict';
import test from 'node:test';
import { dmConversationList } from '../../../../shared/dm-conversation-list.mjs';

function conversation(id, overrides = {}) {
  return {
    id, available: true, favorite: false, lastMessageAtMs: null, unreadCount: 0, ...overrides,
  };
}

const ids = result => result.rows.map(row => row.id);

test('the first visit opens Friends whether or not conversations exist', () => {
  assert.deepEqual(dmConversationList({ conversations: [] }), {
    selection: { kind: 'friends' },
    rows: [],
  });
  const withConversation = dmConversationList({ conversations: [conversation('existing')] });
  assert.deepEqual(withConversation.selection, { kind: 'friends' });
  assert.deepEqual(ids(withConversation), ['existing']);
});

test('restores the available previous conversation even when another ranks first', () => {
  const conversations = [
    conversation('previous', { lastMessageAtMs: 1 }),
    conversation('recent', { favorite: true, lastMessageAtMs: 20 }),
  ];
  const result = dmConversationList({ conversations, previousId: 'previous' });
  assert.deepEqual(result.selection, { kind: 'conversation', id: 'previous' });
  assert.deepEqual(ids(result), ['recent', 'previous']);
});

test('a missing, unavailable or ambiguous previous conversation falls back to Friends', () => {
  const conversations = [
    conversation('visible'),
    conversation('unavailable', { available: false, favorite: true, unreadCount: 2 }),
    conversation('unconfirmed', { available: null }),
    conversation('duplicate', { unreadCount: 5 }),
    conversation('duplicate', { available: false }),
  ];
  for (const previousId of ['removed', 'unavailable', 'unconfirmed', 'duplicate']) {
    const result = dmConversationList({ conversations, previousId });
    assert.deepEqual(result.selection, { kind: 'friends' });
    assert.deepEqual(ids(result), ['visible']);
  }
  const reordered = dmConversationList({ conversations: [...conversations].reverse(), previousId: 'duplicate' });
  assert.deepEqual(reordered.selection, { kind: 'friends' });
  assert.deepEqual(ids(reordered), ['visible']);
});

test('sorts favorites first, then recency, then ordinal conversation ID', () => {
  const conversations = [
    conversation('regular-unopened'),
    conversation('favorite-older', { favorite: true, lastMessageAtMs: 1 }),
    conversation('regular-newer', { lastMessageAtMs: 99 }),
    conversation('favorite-empty', { favorite: true }),
    conversation('favorite-b', { favorite: true, lastMessageAtMs: 10 }),
    conversation('favorite-a', { favorite: true, lastMessageAtMs: 10 }),
    conversation('regular-zero', { lastMessageAtMs: 0 }),
  ];
  const expected = [
    'favorite-a', 'favorite-b', 'favorite-older', 'favorite-empty',
    'regular-newer', 'regular-zero', 'regular-unopened',
  ];
  assert.deepEqual(ids(dmConversationList({ conversations })), expected);
  assert.deepEqual(ids(dmConversationList({ conversations: [...conversations].reverse() })), expected);
});

test('projects unread indicators and filters without closing an open read conversation', () => {
  const conversations = [
    conversation('read', { favorite: true, lastMessageAtMs: 50 }),
    conversation('unread', { lastMessageAtMs: 20, unreadCount: 2 }),
    conversation('favorite-unread', { favorite: true, lastMessageAtMs: 1, unreadCount: 1 }),
    conversation('unmeasured', { lastMessageAtMs: 30, unreadCount: null }),
  ];
  const all = dmConversationList({ conversations, previousId: 'read' });
  assert.deepEqual(all.rows.map(({ id, unreadCount, unread }) => [id, unreadCount, unread]), [
    ['read', 0, false], ['favorite-unread', 1, true], ['unmeasured', null, false], ['unread', 2, true],
  ]);

  const filtered = dmConversationList({ conversations, previousId: 'read', unreadOnly: true });
  assert.deepEqual(filtered.selection, all.selection);
  assert.deepEqual(ids(filtered), ['favorite-unread', 'unread']);
});

test('uses fresh immutable inputs and preserves unknown or invalid metadata as unknown', () => {
  const older = Object.freeze(conversation('older', { lastMessageAtMs: 1, unreadCount: 1 }));
  const missing = Object.freeze(conversation('missing', { lastMessageAtMs: Infinity, unreadCount: -1 }));
  const input = Object.freeze([missing, older]);
  const all = dmConversationList({ conversations: input, previousId: 'older' });
  assert.deepEqual(ids(all), ['older', 'missing']);
  assert.deepEqual(all.rows[1], {
    id: 'missing', favorite: false, lastMessageAtMs: null, unreadCount: null, unread: false,
  });

  const updated = dmConversationList({
    conversations: [conversation('missing', { lastMessageAtMs: 4, unreadCount: 3 }), older],
    previousId: 'older',
    unreadOnly: true,
  });
  assert.deepEqual(ids(updated), ['missing', 'older']);
  assert.deepEqual(updated.selection, all.selection);
  assert.deepEqual(input.map(row => row.id), ['missing', 'older']);
});
