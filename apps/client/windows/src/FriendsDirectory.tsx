import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { Icon } from './Controls';
import { t } from './i18n';
import { Button } from './ui/Button';

export type FriendsDirectoryAccess = {
  list(cursor: string | null): Promise<FriendsDirectoryPage>;
  onClear(callback: () => void): () => void;
};

type DirectoryPage = Extract<FriendsDirectoryPage, { status: 'ready' }>;
type View = DirectoryPage | { status: 'locked' | 'loading' | 'unavailable' | 'storage-uninitialized' };

export function FriendsDirectory({ kind, list, onClear, onOpen, unreadOnly, onUnreadOnlyChange }: FriendsDirectoryAccess & {
  kind: 'friends' | 'requests';
  onOpen?(peerId: string): void;
  unreadOnly?: boolean;
  onUnreadOnlyChange?(value: boolean): void;
}) {
  const [view, setView] = useState<View>({ status: 'locked' });
  const [loadingMore, setLoadingMore] = useState(false);
  const [now, setNow] = useState(Date.now);
  const generation = useRef(0);
  const pending = useRef(false);
  const id = useId();
  const foreground = () => !document.hidden && document.hasFocus();

  const load = useCallback(async (previous?: DirectoryPage) => {
    if (!foreground() || pending.current) return;
    const current = ++generation.current;
    pending.current = true;
    if (previous) setLoadingMore(true);
    else setView({ status: 'loading' });
    try {
      const result = await list(previous?.nextCursor ?? null);
      if (generation.current !== current || !foreground()) return;
      if (result.status !== 'ready') {
        const status = result.status === 'locked' || result.status === 'storage-uninitialized' ? result.status : 'unavailable';
        setView({ status });
        return;
      }
      const rows = new Map((previous?.rows ?? []).map(row => [row.peerId, row]));
      for (const row of result.rows) rows.set(row.peerId, row);
      setNow(value => Math.max(value, Date.now()));
      setView({ ...result, rows: [...rows.values()] });
    } catch {
      if (generation.current === current && foreground()) setView({ status: 'unavailable' });
    } finally {
      if (generation.current === current) {
        pending.current = false;
        setLoadingMore(false);
      }
    }
  }, [list]);

  useLayoutEffect(() => {
    function clear() {
      generation.current++;
      pending.current = false;
      setLoadingMore(false);
      setView({ status: 'locked' });
    }
    function focus() {
      if (foreground()) void load();
    }
    function visibilityChanged() {
      if (document.hidden) clear();
      else focus();
    }
    const unsubscribe = onClear(clear);
    window.addEventListener('blur', clear);
    window.addEventListener('focus', focus);
    document.addEventListener('visibilitychange', visibilityChanged);
    focus();
    return () => {
      generation.current++;
      pending.current = false;
      unsubscribe();
      window.removeEventListener('blur', clear);
      window.removeEventListener('focus', focus);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [load, onClear]);

  const rows = view.status === 'ready' ? view.rows.filter(row => !('expiresAtMs' in row) || row.expiresAtMs > now) : [];
  const visibleRows = unreadOnly ? rows.filter(row => 'unread' in row && (row.unread ?? 0) > 0) : rows;
  const deadline = rows.reduce((earliest, row) => 'expiresAtMs' in row ? Math.min(earliest, row.expiresAtMs) : earliest, Infinity);

  useEffect(() => {
    if (!Number.isFinite(deadline)) return;
    let timer: ReturnType<typeof setTimeout>;
    function expire() {
      const current = Date.now();
      if (deadline <= current) setNow(value => Math.max(value, current));
      else timer = setTimeout(expire, Math.min(2_147_483_647, deadline - current));
    }
    expire();
    return () => clearTimeout(timer);
  }, [deadline]);

  return <div className="friends-directory">
    {view.status === 'locked' && <Button type="button" onClick={() => void load()}>{t('Обновить список')}</Button>}
    {view.status === 'loading' && <p role="status">{t('Загружаем список…')}</p>}
    {view.status === 'unavailable' && <>
      <p role="status">{t('Список пока недоступен.')}</p>
      <Button type="button" onClick={() => void load()}>{t('Повторить')}</Button>
    </>}
    {view.status === 'storage-uninitialized' && <>
      <p role="status">{t('Защищённое хранилище для этого профиля ещё не создано.')}</p>
      <Button type="button" onClick={() => void load()}>{t('Обновить список')}</Button>
    </>}
    {view.status === 'ready' && <>
      {onUnreadOnlyChange && <Button type="button" aria-pressed={unreadOnly ?? false}
        onClick={() => onUnreadOnlyChange(!unreadOnly)}>{t('Только непрочитанные')}</Button>}
      {visibleRows.length > 0 && <ul className="friends-directory-rows">{visibleRows.map(row => {
        const alias = kind === 'friends' && 'alias' in row ? row.alias : undefined;
        const unread = kind === 'friends' && 'unread' in row ? row.unread ?? 0 : 0;
        const countId = unread > 0 ? id + '-unread-' + row.peerId : undefined;
        const favoriteId = kind === 'friends' && 'favorite' in row && row.favorite ? id + '-favorite-' + row.peerId : undefined;
        const description = [favoriteId, countId].filter(Boolean).join(' ') || undefined;
        const publicId = <bdi dir="ltr">{row.peerId}</bdi>;
        const label = alias ? <bdi className="friends-directory-alias">{alias}</bdi> : publicId;
        return <li key={row.peerId}>
          {kind === 'friends' && onOpen
            ? <Button type="button" disabled={loadingMore} aria-describedby={description}
              onClick={() => onOpen(row.peerId)}>{label}</Button>
            : label}
          {alias && publicId}
          {favoriteId && <span id={favoriteId} className="friends-directory-favorite" role="img" aria-label={t('Избранное')}>
            <Icon name="star" size={14}/>
          </span>}
          {countId && <span id={countId} className="friends-directory-unread" role="img"
            aria-label={t('Непрочитанных сообщений: {0}', unread)}>{unread > 99 ? '99+' : unread}</span>}
          {'direction' in row && <span>{t(row.direction === 'incoming' ? 'Входящий запрос' : 'Исходящий запрос')}</span>}
        </li>;
      })}</ul>}
      {!visibleRows.length && unreadOnly && <p role="status">
        {t(view.nextCursor === null ? 'Непрочитанных диалогов пока нет.' : 'В загруженных диалогах нет непрочитанных сообщений.')}
      </p>}
      {!rows.length && !unreadOnly && view.nextCursor === null && <p role="status">
        {t(kind === 'friends' ? 'Подтверждённых друзей пока нет.' : 'Активных запросов пока нет.')}
      </p>}
      {view.nextCursor !== null && <Button type="button" disabled={loadingMore} onClick={() => void load(view)}>
        {t('Показать ещё')}
      </Button>}
    </>}
  </div>;
}
