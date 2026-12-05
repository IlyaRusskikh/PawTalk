import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { messagePreview } from '../../../../shared/chat-format.mjs';
import { Modal } from './Modal';
import { Button } from './ui/Button';
import { t } from './i18n';

type BookmarkPage = Extract<FriendsHistoryPage, { status: 'ready' }>;
type SetBookmark = NonNullable<NonNullable<Window['desktop']>['setFriendsMessageBookmark']>;

export function FriendsConversationBookmarks({ list, remove, onOpen, onClear, onClose }: {
  list(cursor: string | null): Promise<FriendsHistoryPage>;
  remove?(target: FriendsReplyTarget): ReturnType<SetBookmark>;
  onOpen(target: FriendsReplyTarget): void;
  onClear(callback: () => void): () => void;
  onClose(): void;
}) {
  const [page, setPage] = useState<BookmarkPage | null>(null);
  const [activity, setActivity] = useState<'loading' | 'changing' | null>('loading');
  const [error, setError] = useState<'list' | 'remove' | null>(null);
  const closeActions = useRef<HTMLDivElement>(null);
  const epoch = useRef(0);
  const active = useRef(false);
  const pending = useRef(false);

  useLayoutEffect(() => {
    active.current = true;
    function invalidate() {
      active.current = false;
      epoch.current++;
    }
    function visibilityChanged() {
      if (document.hidden) invalidate();
    }
    const unsubscribe = onClear(invalidate);
    window.addEventListener('blur', invalidate);
    document.addEventListener('visibilitychange', visibilityChanged);
    return () => {
      invalidate();
      unsubscribe();
      window.removeEventListener('blur', invalidate);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [onClear]);

  function canUpdate(current: number) {
    return active.current && current === epoch.current && !document.hidden && document.hasFocus();
  }

  async function load(previous?: BookmarkPage) {
    if (pending.current || !canUpdate(epoch.current)) return;
    const cursor = previous?.nextCursor ?? null;
    const current = ++epoch.current;
    pending.current = true;
    setActivity('loading');
    setError(null);
    try {
      const result = await list(cursor);
      if (!canUpdate(current)) return;
      if (result.status !== 'ready') {
        setError('list');
        return;
      }
      setPage(previous && cursor ? { ...result, items: [...previous.items, ...result.items] } : result);
    } catch {
      if (canUpdate(current)) setError('list');
    } finally {
      pending.current = false;
      if (canUpdate(current)) setActivity(null);
    }
  }

  async function unbookmark(target: FriendsReplyTarget) {
    if (!remove || pending.current || !canUpdate(epoch.current)) return;
    const current = ++epoch.current;
    pending.current = true;
    let reload = false;
    setActivity('changing');
    setError(null);
    try {
      const result = await remove(target);
      if (!canUpdate(current)) return;
      if (result.status === 'none' || result.status === 'updated' && !result.bookmarked) {
        reload = !!page?.nextCursor;
        setPage(previous => previous && { ...previous, nextCursor: null,
          items: previous.items.filter(item => item.messageId !== target.messageId ||
            (item.direction ?? 'incoming') !== target.direction) });
        closeActions.current?.querySelector('button')?.focus();
      } else setError('remove');
    } catch {
      if (canUpdate(current)) setError('remove');
    } finally {
      pending.current = false;
      if (canUpdate(current)) {
        setActivity(null);
        if (reload) void load();
      }
    }
  }

  useEffect(() => {
    let entered = true;
    queueMicrotask(() => { if (entered) void load(); });
    return () => { entered = false; };
  }, []);

  return <Modal title={t('Закладки сообщений')} className="friends-bookmarks-dialog" onClose={onClose}
    error={error === 'list' ? t('Не удалось загрузить закладки.') :
      error === 'remove' ? t('Не удалось изменить закладку в защищённом хранилище.') : undefined}>
    <p>{t('Закладки видны только вам на этом устройстве.')}</p>
    {activity === 'loading' && <p role="status">{t('Загружаем закладки…')}</p>}
    {page?.items.length ? <ol className="friends-bookmark-items">
      {page.items.map(item => {
        const target = { messageId: item.messageId, direction: item.direction ?? 'incoming' } as const;
        return <li key={target.direction + '-' + target.messageId}>
          {target.direction === 'outgoing' && <small>{t('Исходящее')}</small>}
          <p dir="auto">{item.attachment ? item.text : messagePreview(item.text, t('Спойлер'))}</p>
          <div className="friends-conversations-actions">
            <Button type="button" disabled={activity !== null}
              onClick={() => { if (!pending.current && canUpdate(epoch.current)) onOpen(target); }}>
              {t('Открыть сообщение в истории')}
            </Button>
            {remove && <Button type="button" className="friends-bookmark-remove" disabled={activity !== null}
              onClick={() => void unbookmark(target)}>{t('Удалить закладку')}</Button>}
          </div>
        </li>;
      })}
    </ol> : null}
    {page?.nextCursor === null && !page.items.length && !activity && !error &&
      <p role="status">{t('В этом диалоге пока нет закладок.')}</p>}
    {error === 'list' ? <Button type="button" onClick={() => void load(page?.nextCursor ? page : undefined)}>{t('Повторить')}</Button> :
      page?.nextCursor && <Button type="button" disabled={activity !== null} onClick={() => void load(page)}>{t('Показать ещё')}</Button>}
    <div className="modal-actions" ref={closeActions}>
      <Button autoFocus type="button" onClick={onClose}>{t('Закрыть')}</Button>
    </div>
  </Modal>;
}
