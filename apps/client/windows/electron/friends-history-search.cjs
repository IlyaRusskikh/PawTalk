'use strict';

const maxQueryUnits = 160;
const maxSnippetPoints = 200;
const maxResults = 20;
const maxHistoryPages = 4;
const maxPeerPages = 4;
const maximumDateMs = 8_640_000_000_000_000;
const httpLink = /(?<![\p{L}\p{N}_/\\])https?:\/\/(?![/\\])[^\s<>"'\x60\p{Cc}\p{Cf}\\]+/giu;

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
      Reflect.ownKeys(filters).length !== (Object.hasOwn(filters, 'incomingOnly') ? 4 : 3) ||
      !Object.hasOwn(filters, 'fromMs') || !Object.hasOwn(filters, 'toMs') || !Object.hasOwn(filters, 'linksOnly')) return null;
  const { fromMs, toMs, linksOnly } = filters;
  const incomingOnly = Object.hasOwn(filters, 'incomingOnly') ? filters.incomingOnly : false;
  if ((fromMs !== null && !validReceivedAt(fromMs)) || (toMs !== null && !validReceivedAt(toMs)) ||
      (fromMs !== null && toMs !== null && fromMs >= toMs) || typeof linksOnly !== 'boolean' ||
      typeof incomingOnly !== 'boolean') return null;
  return { fromMs, toMs, linksOnly, incomingOnly };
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

function clipPoints(points, start, end) {
  if (points.length <= maxSnippetPoints) return points.join('');
  const context = Math.min(60, Math.max(0, maxSnippetPoints - (end - start)));
  const from = Math.min(Math.max(0, start - context), points.length - maxSnippetPoints);
  const to = from + maxSnippetPoints;
  return (from > 0 ? '…' : '') + points.slice(from, to).join('') + (to < points.length ? '…' : '');
}

function filterSnippet(text, link) {
  if (text.length <= maxSnippetPoints) return text;
  if (!link) return clipPoints(Array.from(text), 0, 0);
  const start = Array.from(text.slice(0, link.index)).length;
  const length = Array.from(text.slice(link.index, link.index + link.length)).length;
  return clipPoints(Array.from(text), start, start + length);
}

function matchSnippet(text, query) {
  const normalized = text.normalize('NFC');
  const match = normalized.toLowerCase().indexOf(query);
  if (match < 0) return null;
  if (normalized.length <= maxSnippetPoints) return normalized;
  const points = Array.from(normalized);
  if (points.length <= maxSnippetPoints) return normalized;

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
  return clipPoints(points, start, end);
}

async function scanHistory({ peerId, query, filters, cursor, mayRead, listPeers, readHistory }) {
  const position = cursor ? { ...cursor } : { peerId, peerCursor: null, historyCursor: null };
  const items = [];
  let peerPages = 0;
  let historyPages = 0;
  while (items.length < maxResults && historyPages < maxHistoryPages) {
    if (!mayRead()) return null;
    if (position.peerId === null) {
      if (peerPages === maxPeerPages) break;
      peerPages++;
      const page = await listPeers(position.peerCursor);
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
    const page = await readHistory(position.peerId, position.historyCursor, remaining);
    if (!mayRead()) return null;
    if (page.payload.items.length > remaining) throw new Error('Invalid Friends search history page');
    for (const { messageId, sequence, text, receivedAtMs, direction, sentAtMs } of page.payload.items) {
      const outgoing = direction === 'outgoing';
      if (filters.incomingOnly && outgoing) continue;
      const timestamp = outgoing ? sentAtMs : receivedAtMs;
      if ((filters.fromMs !== null && (timestamp === undefined || timestamp < filters.fromMs)) ||
          (filters.toMs !== null && (timestamp === undefined || timestamp >= filters.toMs))) continue;
      const link = filters.linksOnly ? firstHttpLink(text) : null;
      if (filters.linksOnly && !link) continue;
      const snippet = query ? matchSnippet(text, query) : filterSnippet(text, link);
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
      if (peerId !== null || position.peerCursor === null) return { payload: { items }, cursor: null };
      position.peerId = null;
    }
  }
  return { payload: { items }, cursor: position };
}

module.exports = { normalizeSearchQuery, normalizeSearchFilters, scanHistory, validReceivedAt };
