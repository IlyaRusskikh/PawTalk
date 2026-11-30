import { useEffect, useState } from 'react';

type Desktop = NonNullable<Window['desktop']>;
type Message = { messageId: string; direction?: 'incoming' | 'outgoing'; historyImported?: boolean;
  attachment?: unknown; interactive?: unknown };

export function useFriendsSharedPins(reader: Desktop['readFriendsSharedPins'], peerId: string | undefined, token: string | undefined,
  messages: readonly Message[] | undefined, onClear: (callback: () => void) => () => void, onActivity?: (callback: () => void) => () => void) {
  const [snapshot, setSnapshot] = useState<{ peerId: string; token: string; states: ReadonlyMap<string, boolean> }>();
  const [reload, setReload] = useState(0);

  useEffect(() => {
    if (!reader || !peerId || !token || !messages?.length) return;
    const read = reader;
    const scope = { peerId, token };
    const references = messages.filter(message => !message.historyImported && !message.attachment && !message.interactive)
      .map(({ messageId, direction = 'incoming' }) => ({ messageId, direction }));
    let active = true;
    let running = false;
    let requested = false;
    const foreground = () => active && !document.hidden && document.hasFocus();
    async function refresh() {
      if (!foreground()) return;
      if (running) { requested = true; return; }
      running = true;
      try {
        const states = new Map<string, boolean>();
        for (let offset = 0; offset < references.length && foreground(); offset += 64) {
          const batch = references.slice(offset, offset + 64);
          const result = await read({ ...scope, messages: batch });
          if (!foreground()) return;
          if (result.status !== 'ready') { setSnapshot(undefined); return; }
          const expected = new Set(batch.map(message => message.direction + ':' + message.messageId));
          for (const { messageId, direction, pinned } of result.items) {
            const key = direction + ':' + messageId;
            if (expected.has(key) && typeof pinned === 'boolean') states.set(key, pinned);
          }
        }
        if (foreground() && !requested) setSnapshot({ ...scope, states });
      } catch {
        if (foreground()) setSnapshot(undefined);
      } finally {
        running = false;
        if (requested) { requested = false; void refresh(); }
      }
    }
    function clear() { active = false; setSnapshot(undefined); }
    const stopClear = onClear(clear);
    const stopActivity = onActivity?.(() => void refresh());
    window.addEventListener('blur', clear);
    void refresh();
    return () => { active = false; stopClear(); stopActivity?.(); window.removeEventListener('blur', clear); };
  }, [reader, peerId, token, messages, onActivity, onClear, reload]);

  return {
    states: snapshot && snapshot.peerId === peerId && snapshot.token === token ? snapshot.states : undefined,
    refresh: () => setReload(value => value + 1),
  };
}
