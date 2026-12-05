import { useEffect, useRef, useState } from 'react';
import { messagePreview } from '../../../../shared/chat-format.mjs';
import { Modal } from './Modal';
import { Button } from './ui/Button';
import { t } from './i18n';

type Desktop = NonNullable<Window['desktop']>;
type Message = { messageId: string; direction?: 'incoming' | 'outgoing'; historyImported?: boolean;
  attachment?: unknown; interactive?: unknown };

type PinPage = Extract<Awaited<ReturnType<NonNullable<Desktop['listFriendsSharedPins']>>>, { status: 'ready' }>;

export function FriendsSharedPinList({ list, onClear, onOpen, onClose }: {
  list(cursor: string | null): Promise<Awaited<ReturnType<NonNullable<Desktop['listFriendsSharedPins']>>>>;
  onClear(callback: () => void): () => void;
  onOpen(target: FriendsReplyTarget): void;
  onClose(): void;
}) {
  const [page, setPage] = useState<PinPage>();
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState(false);
  const live = useRef<AbortController | undefined>(undefined);
  const reading = useRef(false);

  async function load(previous?: PinPage) {
    const lease = live.current;
    const foreground = () => lease && !lease.signal.aborted && !document.hidden && document.hasFocus();
    if (!foreground() || reading.current) return;
    reading.current = true;
    setLoading(true);
    setFailed(false);
    try {
      const selectedCursor = previous?.nextCursor ?? null;
      const result = await list(selectedCursor);
      if (!foreground()) return;
      if (result.status === 'locked') { onClose(); return; }
      if (result.status !== 'ready' || (selectedCursor !== null && result.nextCursor === selectedCursor)) {
        setFailed(true);
        return;
      }
      const items = new Map((previous?.items ?? []).map(item => [item.direction + ':' + item.messageId, item]));
      for (const item of result.items) items.set(item.direction + ':' + item.messageId, item);
      setPage({ ...result, items: [...items.values()] });
    } catch { if (foreground()) setFailed(true); }
    finally {
      if (live.current === lease) reading.current = false;
      if (foreground()) setLoading(false);
    }
  }

  useEffect(() => {
    const lease = new AbortController();
    live.current = lease;
    reading.current = false;
    function clear() { lease.abort(); setPage(undefined); }
    function visibility() { if (document.hidden) clear(); }
    const unsubscribe = onClear(clear);
    window.addEventListener('blur', clear);
    document.addEventListener('visibilitychange', visibility);
    queueMicrotask(() => { if (!lease.signal.aborted) void load(); });
    return () => {
      lease.abort();
      unsubscribe();
      window.removeEventListener('blur', clear);
      document.removeEventListener('visibilitychange', visibility);
    };
  }, [onClear]);

  return <Modal title={t('Закреплённые сообщения')} className="friends-bookmarks-dialog" onClose={onClose}
    error={failed ? t('Не удалось загрузить закреплённые сообщения.') : undefined}>
    {loading && <p role="status">{t('Загружаем закреплённые сообщения…')}</p>}
    {page?.items.length ? <ol className="friends-bookmark-items">{page.items.map(item =>
      <li key={item.direction + ':' + item.messageId}>
        <p dir="auto">{messagePreview(item.text, t('Спойлер'))}</p>
        <Button type="button" disabled={loading} onClick={() => {
          const lease = live.current;
          if (lease && !lease.signal.aborted && !reading.current && !document.hidden && document.hasFocus()) {
            onOpen({ messageId: item.messageId, direction: item.direction });
          }
        }}>
          {t('Открыть сообщение в истории')}
        </Button>
      </li>,
    )}</ol> : null}
    {page?.nextCursor === null && !page.items.length && !loading && !failed &&
      <p role="status">{t('В этом диалоге пока нет закреплённых сообщений.')}</p>}
    {failed ? <Button type="button" onClick={() => void load(page)}>{t('Повторить')}</Button> :
      page?.nextCursor && <Button type="button" disabled={loading} onClick={() => void load(page)}>{t('Показать ещё')}</Button>}
    <div className="modal-actions"><Button type="button" autoFocus onClick={onClose}>{t('Закрыть')}</Button></div>
  </Modal>;
}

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
