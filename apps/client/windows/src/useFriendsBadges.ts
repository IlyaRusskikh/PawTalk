import { useLayoutEffect, useState } from 'react';

function validCounts(counts: FriendsBadgeCounts | null) {
  return counts && [counts.unreadMessages, counts.incomingRequests].every(
    count => Number.isInteger(count) && count >= 0 && count <= 100,
  ) ? counts : null;
}

export function useFriendsBadges(enabled = true) {
  const [counts, setCounts] = useState<FriendsBadgeCounts | null>(null);

  useLayoutEffect(() => {
    if (!enabled) {
      setCounts(null);
      return;
    }
    const { getFriendsBadges, onFriendsBadgesChanged, onFriendsHistoryCleared } = window.desktop ?? {};
    if (!getFriendsBadges || !onFriendsBadgesChanged || !onFriendsHistoryCleared) return;

    const canDisplay = () => !document.hidden && document.hasFocus();
    let active = true;
    let foreground = canDisplay();
    let generation = 0;

    function clear() {
      if (!active) return;
      generation++;
      setCounts(null);
    }

    const refresh = async () => {
      const current = ++generation;
      try {
        const snapshot = await getFriendsBadges();
        if (active && foreground && canDisplay() && current === generation) setCounts(validCounts(snapshot));
      } catch {
        if (active && current === generation) setCounts(null);
      }
    };

    function loseFocus() {
      foreground = false;
      clear();
    }

    function restoreFocus() {
      if (foreground || !canDisplay()) return;
      foreground = true;
      void refresh();
    }

    function visibilityChanged() {
      if (document.hidden) loseFocus();
      else restoreFocus();
    }

    const unsubscribe = onFriendsBadgesChanged(update => {
      generation++;
      if (active && foreground && canDisplay()) setCounts(validCounts(update));
    });
    const unsubscribeClear = onFriendsHistoryCleared(clear);
    window.addEventListener('blur', loseFocus);
    window.addEventListener('focus', restoreFocus);
    document.addEventListener('visibilitychange', visibilityChanged);
    if (foreground) void refresh();

    return () => {
      active = false;
      unsubscribe();
      unsubscribeClear();
      window.removeEventListener('blur', loseFocus);
      window.removeEventListener('focus', restoreFocus);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [enabled]);

  return enabled ? counts : null;
}
