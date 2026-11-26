function countOrUnknown(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : null;
}

function compareRows(left, right) {
  if (left.favorite !== right.favorite) return left.favorite ? -1 : 1;
  const recency = (right.lastMessageAtMs ?? -1) - (left.lastMessageAtMs ?? -1);
  return recency || Number(left.id > right.id) - Number(left.id < right.id);
}

// The current profile's adapter supplies one row per conversation. Availability
// means it can be opened locally, including offline history when appropriate.
// The unread filter changes the visible list independently from the open view.
export function dmConversationList({ conversations, previousId, unreadOnly = false }) {
  const distinct = new Map();
  for (const conversation of conversations) {
    const { id, available, favorite, lastMessageAtMs, unreadCount } = conversation ?? {};
    if (typeof id !== 'string' || id.length === 0) continue;
    // Ambiguous rows cannot restore a stale dialog or manufacture an unread badge.
    if (distinct.has(id) || available !== true) {
      distinct.set(id, null);
      continue;
    }
    const count = countOrUnknown(unreadCount);
    distinct.set(id, {
      id,
      favorite: favorite === true,
      lastMessageAtMs: countOrUnknown(lastMessageAtMs),
      unreadCount: count,
      unread: count !== null && count > 0,
    });
  }

  const previous = distinct.get(previousId);
  const selection = previous ? { kind: 'conversation', id: previous.id } : { kind: 'friends' };
  const rows = [...distinct.values()]
    .filter(row => row !== null && (!unreadOnly || row.unread))
    .sort(compareRows);
  return { selection, rows };
}
