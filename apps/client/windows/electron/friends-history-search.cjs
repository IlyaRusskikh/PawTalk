'use strict';

const maxQueryUnits = 160;
const maxSnippetPoints = 200;
const maxResults = 20;
const maxHistoryPages = 4;
const maxPeerPages = 4;

function normalizeSearchQuery(query) {
  if (typeof query !== 'string' || query.length > maxQueryUnits ||
      /[\p{Cc}\p{Cs}\p{Bidi_Control}\u2028\u2029]/u.test(query)) return null;
  return query.trim().normalize('NFC').toLowerCase() || null;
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
  const context = Math.min(60, Math.max(0, maxSnippetPoints - (end - start)));
  const from = Math.min(Math.max(0, start - context), points.length - maxSnippetPoints);
  const to = from + maxSnippetPoints;
  return (from > 0 ? '…' : '') + points.slice(from, to).join('') + (to < points.length ? '…' : '');
}

async function scanIncomingHistory({ peerId, query, cursor, mayRead, listPeers, readHistory }) {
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
    for (const { messageId, sequence, text } of page.payload.items) {
      const snippet = matchSnippet(text, query);
      if (snippet !== null) items.push({ peerId: position.peerId, messageId, sequence, text: snippet });
    }
    position.historyCursor = page.cursor;
    if (position.historyCursor === null) {
      if (peerId !== null || position.peerCursor === null) return { payload: { items }, cursor: null };
      position.peerId = null;
    }
  }
  return { payload: { items }, cursor: position };
}

module.exports = { normalizeSearchQuery, scanIncomingHistory };
