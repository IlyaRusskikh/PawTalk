'use strict';

const { createHash } = require('node:crypto');

const pageSize = 25;
const maxPages = 64;
const maxHistoryPages = 32;
const maxHistoryPlaintextBytes = 1536;
const maxReviewedHistoryRows = maxHistoryPages * pageSize;
const maxSnapshotBytes = 2 * 1024 * 1024;
const maxTextBytes = 64 * 1024;
const historySelectionKey = /^(incoming|outgoing)\.[0-9a-f]{64}$/;
const phases = ['timeline', 'recent', 'legacy', 'chronological'];
const isId = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });
const tooLarge = Object.freeze({ status: 'too-large' });
const invalid = () => new Error('Invalid protected Friends history transfer source');

class CaptureRetired extends Error {}

function isFriendsHistoryTransferSelection(keys) {
  return Array.isArray(keys) && keys.length > 0 && keys.length <= maxPages * pageSize &&
    Array.from(keys).every(key => typeof key === 'string' && key.length === 73 && historySelectionKey.test(key)) && new Set(keys).size === keys.length;
}

function friendsHistoryTextSnapshotDigest(rows) {
  return createHash('sha256').update(JSON.stringify(rows)).digest('hex');
}

function readFriendsHistoryTextReview(input, { sender, deadline }) {
  const fields = ['snapshotDigest', 'rowCount', 'expiresAtMs', ...(sender ? ['selectedKeys'] : [])];
  if (!input || typeof input !== 'object' || Array.isArray(input) || Reflect.ownKeys(input).length !== fields.length ||
      !fields.every(field => Object.hasOwn(input, field))) return null;
  const { snapshotDigest, rowCount, expiresAtMs, selectedKeys } = input;
  if (!isId(snapshotDigest) || !isTime(rowCount) || rowCount > maxReviewedHistoryRows || !isTime(expiresAtMs) ||
      !isTime(deadline) || expiresAtMs > deadline ||
      (sender && (!isFriendsHistoryTransferSelection(selectedKeys) || selectedKeys.length !== rowCount))) return null;
  const review = Object.freeze({ snapshotDigest, rowCount, expiresAtMs });
  return Object.freeze({ review, ...(sender && { selectedKeys: Object.freeze([...selectedKeys]) }) });
}

function nextHistoryCursor(next, current) {
  if (next === null) return null;
  const { phase, before } = next ?? {};
  const following = phases.indexOf(phase);
  const preceding = current === null ? -1 : phases.indexOf(current.phase);
  if (following < 0 || following < preceding || typeof before !== 'string' ||
      (phase === 'chronological' ? !isFriendsChronologicalCursor(before)
        : phase === 'legacy' ? before !== '' && !isId(before) : before.length !== 16 || /\D/.test(before)) ||
      (following === preceding && ((current.before !== '' && before >= current.before) || before === ''))) throw invalid();
  return { phase, before };
}

function isFriendsChronologicalCursor(before) {
  return typeof before === 'string' && before.length === 81 && /^[0-9]{16}[01][a-f0-9]{64}$/.test(before) &&
    Number(before.slice(0, 16)) <= 8.64e15;
}

function projectText(row, direction) {
  const { messageId, text, replyTo } = row;
  const timeMs = (direction === 'outgoing' ? row.sentAtMs : row.receivedAtMs) ?? null;
  if (typeof text !== 'string' || text.length === 0 || Buffer.byteLength(text) > maxTextBytes ||
      (timeMs !== null && !isTime(timeMs))) throw invalid();
  const result = { direction, messageId, text, timeMs };
  if (replyTo !== undefined) {
    if (!isId(replyTo?.messageId) || !['incoming', 'outgoing'].includes(replyTo.direction)) throw invalid();
    result.replyTo = Object.freeze({ direction: replyTo.direction, messageId: replyTo.messageId });
  }
  return Object.freeze(result);
}

function readFriendsHistoryTransferRows(rows) {
  if (!Array.isArray(rows) || rows.length === 0 || rows.length > pageSize) throw invalid();
  const seen = new Set();
  return Object.freeze(rows.map(row => {
    const { direction, messageId, text, timeMs, replyTo } = row ?? {};
    const fields = replyTo === undefined ? ['direction', 'messageId', 'text', 'timeMs'] : ['direction', 'messageId', 'text', 'timeMs', 'replyTo'];
    const key = direction + '.' + messageId;
    if (!row || typeof row !== 'object' || Reflect.ownKeys(row).length !== fields.length || !fields.every(field => Object.hasOwn(row, field)) ||
        !['incoming', 'outgoing'].includes(direction) || !isId(messageId) || seen.has(key) ||
        (timeMs === null ? direction === 'outgoing' : !isTime(timeMs) || timeMs > 8.64e15) ||
        (replyTo !== undefined && (!replyTo || typeof replyTo !== 'object' || Reflect.ownKeys(replyTo).length !== 2 ||
          !Object.hasOwn(replyTo, 'direction') || !Object.hasOwn(replyTo, 'messageId') ||
          !isId(replyTo.messageId) || !['incoming', 'outgoing'].includes(replyTo.direction) ||
          (replyTo.direction === direction && replyTo.messageId === messageId)))) throw invalid();
    seen.add(key);
    return projectText({ messageId, text, sentAtMs: timeMs, receivedAtMs: timeMs, replyTo }, direction);
  }));
}

function friendsHistoryTextPacket({ binding, envelopeId, expiresAtMs, revision, pageCount, snapshotDigest, transferId, peerId }, rows) {
  return { version: 2, kind: 'own-history-text', binding, envelopeId, expiresAtMs, revision, pageCount, snapshotDigest, transferId, peerId,
    rows: readFriendsHistoryTransferRows(rows) };
}

function splitFriendsHistoryTextPages(rows, expiresAtMs) {
  // The actual identifiers are fixed-length hex. Reserve the largest revision
  // and page count so a page still fits when sent in the final sequence.
  const maximumHeader = { binding: '0'.repeat(64), envelopeId: '0'.repeat(64), expiresAtMs, revision: maxHistoryPages,
    pageCount: maxHistoryPages, snapshotDigest: '0'.repeat(64), transferId: '0'.repeat(32), peerId: '0'.repeat(64) };
  const fits = page => page.length <= pageSize &&
    Buffer.byteLength(JSON.stringify(friendsHistoryTextPacket(maximumHeader, page))) <= maxHistoryPlaintextBytes;
  const pages = [];
  let page = [];
  for (const row of rows) {
    const candidate = [...page, row];
    if (fits(candidate)) {
      page = candidate;
      continue;
    }
    if (!page.length || pages.length + 1 === maxHistoryPages || !fits([row])) return null;
    pages.push(page);
    page = [row];
  }
  if (page.length) pages.push(page);
  return pages;
}

async function readTextHistory(tx, scope, nowMs, requireLive, selectedKeys) {
  if (typeof tx.readIncomingHistory !== 'function') return unavailable;
  if (selectedKeys !== undefined && !isFriendsHistoryTransferSelection(selectedKeys)) throw invalid();
  const selected = selectedKeys && new Set(selectedKeys);
  const byKey = selected && new Map();
  const rows = [];
  const excluded = { attachments: 0, interactive: 0, unconfirmedOutgoing: 0 };
  const seen = new Set();
  let encodedBytes = 0;
  let cursor = null;

  for (let index = 0; index < maxPages; index++) {
    requireLive();
    const options = { ...scope, nowMs, cursor, limit: pageSize, includeReceivedAt: true,
      mayRead() { requireLive(); return true; } };
    const mayReadTimeline = !cursor || cursor.phase === 'timeline' || cursor.phase === 'chronological';
    const timeline = mayReadTimeline ? await tx.readConversationTimeline?.({ ...options, localOnly: true }) : null;
    requireLive();
    if (!timeline && mayReadTimeline && cursor) throw invalid();
    const page = timeline ?? await tx.readIncomingHistory(options);
    requireLive();
    if (!Array.isArray(page?.items) || page.items.length > pageSize) throw invalid();
    for (const row of page.items) {
      const { direction = 'incoming', messageId } = row ?? {};
      const key = direction + '.' + messageId;
      if (!['incoming', 'outgoing'].includes(direction) || !isId(messageId) || seen.has(key)) throw invalid();
      seen.add(key);
      if (selected && !selected.has(key)) continue;
      if (row.attachment !== undefined) {
        excluded.attachments++;
        continue;
      }
      if (typeof tx.hasConversationInteractiveHistory !== 'function') return unavailable;
      const interactive = await tx.hasConversationInteractiveHistory({ ...scope, messageId, direction });
      requireLive();
      if (typeof interactive !== 'boolean') throw invalid();
      if (interactive) {
        excluded.interactive++;
        continue;
      }
      if (direction === 'outgoing' && row.historyImported !== true) {
        const delivery = await tx.readOutgoingHistoryDelivery?.({ ...scope, messageId, nowMs });
        requireLive();
        if (delivery?.messageId !== messageId ||
            !['queued', 'authorization-required', 'expired', 'relay-accepted', 'device-delivered', 'read', 'delivery-uncertain'].includes(delivery.deliveryStatus)) {
          throw invalid();
        }
        if (delivery.deliveryStatus !== 'device-delivered' && delivery.deliveryStatus !== 'read') {
          excluded.unconfirmedOutgoing++;
          continue;
        }
      }
      const item = projectText(row, direction);
      encodedBytes += Buffer.byteLength(JSON.stringify(item)) + 1;
      if (encodedBytes > maxSnapshotBytes) return tooLarge;
      if (byKey) byKey.set(key, item);
      else rows.push(item);
    }
    cursor = nextHistoryCursor(page.nextCursor, cursor);
    if (byKey && byKey.size === selected.size) {
      return Object.freeze({ status: 'captured', rows: Object.freeze(selectedKeys.map(key => byKey.get(key))),
        excluded: Object.freeze(excluded) });
    }
    if (cursor === null && selected) return unavailable;
    if (cursor === null) return Object.freeze({ status: 'captured', rows: Object.freeze(rows), excluded: Object.freeze(excluded) });
  }
  return tooLarge;
}

// Main-process prerequisite only. The authenticated transfer owner must keep
// its exact profile, pairing/backup approval and foreground current for this
// detached, in-memory text projection. Publication needs a separate protected
// encryption/import lane. This is never a database or device-state export.
async function captureFriendsHistoryTransferText({ storage, profileId, peerId, requireCurrent, clock = Date.now, selectedKeys } = {}) {
  if (!isId(profileId) || !isId(peerId) || peerId === profileId || typeof requireCurrent !== 'function' ||
      typeof clock !== 'function' || typeof storage?.transaction !== 'function' ||
      (selectedKeys !== undefined && !isFriendsHistoryTransferSelection(selectedKeys))) return unavailable;
  const selection = selectedKeys?.slice();
  let last = 0;
  function requireLive() {
    const at = clock();
    if (requireCurrent() !== true || !isTime(at) || at < last) throw new CaptureRetired();
    last = at;
    return at;
  }
  try {
    requireLive();
    const snapshot = await storage.transaction(tx => readTextHistory(tx, { profileId, peerId }, requireLive(), requireLive, selection), requireLive);
    requireLive();
    return snapshot;
  } catch (error) {
    if (error instanceof CaptureRetired) return unavailable;
    throw error;
  }
}

// Compute the text-only projection that a separate, trusted transfer review
// can approve. Only the source keeps the selected row references. This read
// authorizes no packet, establishes no session and returns no message body.
async function captureFriendsHistoryTextReview({ storage, profileId, peerId, expiresAtMs, requireCurrent, clock = Date.now, selectedKeys } = {}) {
  if (!isTime(expiresAtMs) || typeof requireCurrent !== 'function' || typeof clock !== 'function') return unavailable;
  let observedAt = 0;
  function live() {
    const now = clock();
    if (!isTime(now) || now < observedAt || now >= expiresAtMs || requireCurrent() !== true) return false;
    observedAt = now;
    return true;
  }
  const captured = await captureFriendsHistoryTransferText({ storage, profileId, peerId, requireCurrent: live, clock, selectedKeys });
  if (captured.status !== 'captured') return captured;
  const { rows, excluded } = captured;
  if (!rows.length) return unavailable;
  const fits = rows.length <= maxReviewedHistoryRows && splitFriendsHistoryTextPages(rows, expiresAtMs) !== null;
  if (!live()) return unavailable;
  if (!fits) return tooLarge;
  const review = readFriendsHistoryTextReview({ snapshotDigest: friendsHistoryTextSnapshotDigest(rows), rowCount: rows.length, expiresAtMs,
    selectedKeys: rows.map(({ direction, messageId }) => direction + '.' + messageId) }, { sender: true, deadline: expiresAtMs });
  return review && live() ? Object.freeze({ status: 'ready', ...review, excluded }) : unavailable;
}

module.exports = { captureFriendsHistoryTransferText, readFriendsHistoryTransferRows, isFriendsChronologicalCursor,
  captureFriendsHistoryTransferTextFromTransaction: readTextHistory, isFriendsHistoryTransferSelection,
  captureFriendsHistoryTextReview, friendsHistoryTextSnapshotDigest, readFriendsHistoryTextReview,
  friendsHistoryTextPacket, splitFriendsHistoryTextPages, maxHistoryPages, maxHistoryPlaintextBytes, maxReviewedHistoryRows };
