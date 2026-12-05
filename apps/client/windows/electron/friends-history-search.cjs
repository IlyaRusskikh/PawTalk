'use strict';

const { messageExcerpt } = require('../../../../shared/chat-format.mjs');

const maxQueryUnits = 160;
const maxSnippetPoints = 200;
const maxResults = 20;
const maxHistoryPages = 4;
const maxPeerPages = 4;
const maximumDateMs = 8_640_000_000_000_000;
const profilePattern = /^[a-f0-9]{64}$/;
const httpLink = /(?<![\p{L}\p{N}_/\\])https?:\/\/(?![/\\])[^\s<>"'\x60\p{Cc}\p{Cf}\\]+/giu;
const attachmentKinds = new Set(['image', 'video', 'file']);

function normalizeSearchQuery(query) {
  if (typeof query !== 'string' || query.length > maxQueryUnits ||
      /[\p{Cc}\p{Cs}\p{Bidi_Control}\u2028\u2029]/u.test(query)) return null;
  return query.trim().normalize('NFC').toLowerCase();
}

function validReceivedAt(value) {
  return Number.isSafeInteger(value) && value > 0 && value <= maximumDateMs;
}

function normalizeSearchFilters(filters) {
  if (!filters || typeof filters !== 'object' || Array.isArray(filters) ||
      !['fromMs', 'toMs', 'linksOnly'].every(key => Object.hasOwn(filters, key))) return null;
  const hasLegacySender = Object.hasOwn(filters, 'incomingOnly');
  const hasSender = Object.hasOwn(filters, 'senderId');
  const hasAttachmentKind = Object.hasOwn(filters, 'attachmentKind');
  const expectedKeys = 3 + Number(hasLegacySender || hasSender) + Number(hasAttachmentKind);
  if ((hasLegacySender && hasSender) || Reflect.ownKeys(filters).length !== expectedKeys ||
      (hasAttachmentKind && !attachmentKinds.has(filters.attachmentKind))) return null;
  const { fromMs, toMs, linksOnly } = filters;
  const incomingOnly = hasLegacySender ? filters.incomingOnly : false;
  if ((fromMs !== null && !validReceivedAt(fromMs)) || (toMs !== null && !validReceivedAt(toMs)) ||
      (fromMs !== null && toMs !== null && fromMs >= toMs) || typeof linksOnly !== 'boolean' ||
      typeof incomingOnly !== 'boolean' || (hasSender && (typeof filters.senderId !== 'string' ||
        !profilePattern.test(filters.senderId)))) return null;
  return { fromMs, toMs, linksOnly, incomingOnly, ...(hasSender && { senderId: filters.senderId }),
    ...(hasAttachmentKind && { attachmentKind: filters.attachmentKind }) };
}

function firstHttpLink(text) {
  for (const match of text.matchAll(httpLink)) {
    const visible = match[0].replace(/[.,!?;:)}]+$/u, '');
    const parsed = URL.parse(visible);
    if (parsed && (parsed.protocol === 'http:' || parsed.protocol === 'https:') && /[a-z0-9]/i.test(parsed.hostname)) {
      return { index: match.index, length: visible.length };
    }
  }
  return null;
}

const literalExcerpt = (text, from, to) => text.slice(from, to);

function clipPoints(text, points, start, end, excerpt) {
  if (points.length <= maxSnippetPoints) return excerpt(text, 0, text.length);
  const context = Math.min(60, Math.max(0, maxSnippetPoints - (end - start)));
  const from = Math.min(Math.max(0, start - context), points.length - maxSnippetPoints);
  const to = from + maxSnippetPoints;
  const fromUnit = points.slice(0, from).join('').length;
  const toUnit = fromUnit + points.slice(from, to).join('').length;
  const visible = Array.from(excerpt(text, fromUnit, toUnit)).slice(0, maxSnippetPoints).join('');
  return (from > 0 ? '…' : '') + visible + (to < points.length ? '…' : '');
}

function filterSnippet(text, link, excerpt) {
  if (text.length <= maxSnippetPoints) return excerpt(text, 0, text.length);
  if (!link) return clipPoints(text, Array.from(text), 0, 0, excerpt);
  const start = Array.from(text.slice(0, link.index)).length;
  const length = Array.from(text.slice(link.index, link.index + link.length)).length;
  return clipPoints(text, Array.from(text), start, start + length, excerpt);
}

function matchSnippet(text, query, excerpt) {
  const normalized = text.normalize('NFC');
  const match = normalized.toLowerCase().indexOf(query);
  if (match < 0) return null;
  if (normalized.length <= maxSnippetPoints) return excerpt(normalized, 0, normalized.length);
  const points = Array.from(normalized);
  if (points.length <= maxSnippetPoints) return excerpt(normalized, 0, normalized.length);

  // Case conversion can expand a single code point, for example capital dotted I.
  // Use folded offsets to locate the matching span in the actual text.
  let offset = 0;
  let start = 0;
  let end = 0;
  const matchEnd = match + query.length;
  for (const point of points) {
    if (offset >= matchEnd) break;
    offset += point.toLowerCase().length;
    if (offset <= match) start++;
    end++;
  }
  return clipPoints(normalized, points, start, end, excerpt);
}

async function scanHistory({ localProfileId, peerId, query, filters, cursor, mayRead, listPeers, readHistory, readCaption }) {
  const { senderId } = filters;
  if (senderId !== undefined && (typeof localProfileId !== 'string' || !profilePattern.test(localProfileId))) {
    throw new Error('Missing protected Friends search identity');
  }
  const outgoingOnly = senderId !== undefined && senderId === localProfileId;
  const incomingOnly = filters.incomingOnly || (senderId !== undefined && !outgoingOnly);
  if (incomingOnly && senderId !== undefined && peerId !== null && senderId !== peerId) {
    return mayRead() ? { payload: { items: [] }, cursor: null } : null;
  }
  const scopedPeerId = peerId ?? (incomingOnly ? senderId ?? null : null);
  const position = cursor ? { ...cursor } : { peerId: scopedPeerId, peerCursor: null, historyCursor: null };
  const items = [];
  let peerPages = 0;
  let historyPages = 0;
  function searchText(text, excerpt) {
    const link = filters.linksOnly ? firstHttpLink(text) : null;
    if (filters.linksOnly && !link) return null;
    return query ? matchSnippet(text, query, excerpt) : filterSnippet(text, link, excerpt);
  }
  while (items.length < maxResults && historyPages < maxHistoryPages) {
    if (!mayRead()) return null;
    if (position.peerId === null) {
      if (peerPages === maxPeerPages) break;
      peerPages++;
      const page = await listPeers(position.peerCursor, incomingOnly);
      if (!mayRead()) return null;
      if (page.payload.peers.length > 1) throw new Error('Invalid Friends search peer page');
      position.peerCursor = page.cursor;
      position.peerId = page.payload.peers[0] ?? null;
      if (position.peerId === null) {
        if (position.peerCursor === null) return { payload: { items }, cursor: null };
        continue;
      }
    }

    historyPages++;
    // The native page fits entirely even if every row matches.
    const remaining = maxResults - items.length;
    const page = await readHistory(position.peerId, position.historyCursor, remaining, incomingOnly);
    if (!mayRead()) return null;
    if (page.payload.items.length > remaining) throw new Error('Invalid Friends search history page');
    for (const row of page.payload.items) {
      const { messageId, sequence, text, receivedAtMs, direction, sentAtMs, attachment } = row;
      const outgoing = direction === 'outgoing';
      if ((incomingOnly && outgoing) || (outgoingOnly && !outgoing)) continue;
      if (filters.attachmentKind && attachment?.kind !== filters.attachmentKind) continue;
      const timestamp = outgoing ? sentAtMs : receivedAtMs;
      if ((filters.fromMs !== null && (timestamp === undefined || timestamp < filters.fromMs)) ||
          (filters.toMs !== null && (timestamp === undefined || timestamp >= filters.toMs))) continue;
      let snippet = searchText(text, attachment ? literalExcerpt : messageExcerpt);
      if (snippet === null && readCaption && (attachment?.kind === 'image' || attachment?.kind === 'video')) {
        const caption = await readCaption(position.peerId, row);
        if (!mayRead()) return null;
        if (caption) snippet = searchText(caption, messageExcerpt);
      }
      if (snippet === null) continue;
      const hit = { peerId: position.peerId, messageId, sequence, text: snippet };
      if (outgoing) {
        hit.direction = 'outgoing';
        hit.sentAtMs = sentAtMs;
      } else if (receivedAtMs !== undefined) hit.receivedAtMs = receivedAtMs;
      items.push(hit);
    }
    position.historyCursor = page.cursor;
    if (position.historyCursor === null) {
      if (scopedPeerId !== null || position.peerCursor === null) return { payload: { items }, cursor: null };
      position.peerId = null;
    }
  }
  return { payload: { items }, cursor: position };
}

module.exports = { normalizeSearchQuery, normalizeSearchFilters, scanHistory, validReceivedAt };
