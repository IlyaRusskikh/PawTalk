import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type KeyboardEvent } from 'react';
import { Avatar } from './Avatar';
import { Icon } from './Controls';
import { FriendsDeliveryIcon } from './FriendsMessageDelivery';
import { shortFriendsId } from './friendsDisplayId';
import { t, useLanguage } from './i18n';
import { Button } from './ui/Button';

export type FriendsDirectoryAccess = {
  list(cursor: string | null, hiddenOnly?: true, query?: string, onlineOnly?: true): Promise<FriendsDirectoryPage>;
  onClear(callback: () => void): () => void;
  onChanged?(callback: () => void): () => void;
};

type DirectoryPage = Extract<FriendsDirectoryPage, { status: 'ready' }>;
type DirectoryProgress = DirectoryPage & { seenCursors: Set<string> };
type View = DirectoryProgress | { status: 'locked' | 'loading' | 'unavailable' | 'storage-uninitialized' };

function rowDeadline(row: FriendsDirectoryRow) {
  if ('expiresAtMs' in row) return row.expiresAtMs;
  return row.onlineUntilMs ?? Infinity;
}

function isUnread(row: FriendsDirectoryRow | undefined) {
  return row !== undefined && 'unread' in row && (row.unread ?? 0) > 0;
}

const directoryRowKey = (row: FriendsDirectoryRow) => 'pendingLocal' in row && row.pendingLocal && row.cancelToken
  ? `local:${row.cancelToken}` : row.peerId;

function navigateConversationRows(event: KeyboardEvent<HTMLUListElement>) {
  if (event.defaultPrevented || event.shiftKey || event.ctrlKey || event.altKey || event.metaKey ||
      !['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key) || !(event.target instanceof HTMLElement)) return;
  const button = event.target.closest('button[data-friends-conversation]');
  if (!button) return;
  const buttons = [...event.currentTarget.querySelectorAll<HTMLButtonElement>('button[data-friends-conversation]:enabled')];
  const current = buttons.findIndex(row => row === button);
  if (current < 0) return;
  event.preventDefault();
  const next = event.key === 'Home' ? 0 : event.key === 'End' ? buttons.length - 1 :
    current + (event.key === 'ArrowDown' ? 1 : -1);
  buttons[next]?.focus();
}

export function FriendsDirectory({ kind, list, onClear, onChanged, onOpen, selectedPeerId, unreadOnly, onUnreadOnlyChange,
  hiddenOnly, refreshPaused = false, onUnblock, onResolve, onCancelLocal, onAccepted }: FriendsDirectoryAccess & {
  kind: 'friends' | 'requests' | 'blocked';
  onOpen?(peerId: string): void;
  selectedPeerId?: string;
  onUnblock?(peerId: string, trigger: HTMLButtonElement): void;
  onResolve?(peerId: string, token: string, kind: 'accept' | 'decline'): Promise<FriendsRequestResolution>;
  onCancelLocal?(peerId: string, token: string): Promise<FriendsLocalRequestCancellation>;
  onAccepted?(peerId: string): void;
  unreadOnly?: boolean;
  onUnreadOnlyChange?(value: boolean): void;
  hiddenOnly?: boolean;
  refreshPaused?: boolean;
}) {
  const [view, setView] = useState<View>({ status: 'locked' });
  const [loadingMore, setLoadingMore] = useState(false);
  const [continuationFailed, setContinuationFailed] = useState(false);
  const [resolving, setResolving] = useState(false);
  const [notice, setNotice] = useState<'queued' | 'failed' | 'stale' | 'local-cancelled' | 'local-prepared' | 'local-failed' | null>(null);
  const [confirmingLocal, setConfirmingLocal] = useState<string | null>(null);
  const [now, setNow] = useState(Date.now);
  const [searchText, setSearchText] = useState('');
  const [onlineOnly, setOnlineOnly] = useState(false);
  const activeSearch = useRef('');
  const activeOnlineOnly = useRef(false);
  const activeUnreadOnly = useRef(unreadOnly === true);
  const searchInput = useRef<HTMLInputElement>(null);
  const generation = useRef(0);
  const pending = useRef(false);
  const continuationNeedsRetry = useRef(false);
  const resolvingRequest = useRef(false);
  const noticeRef = useRef<HTMLParagraphElement>(null);
  const directoryRef = useRef<HTMLDivElement>(null);
  const restoreLockedAction = useRef(false);
  const refreshQueued = useRef(false);
  const refreshBlocked = useRef(refreshPaused);
  const refreshForeground = useRef(false);
  const id = useId();
  const language = useLanguage();
  const foreground = () => !document.hidden && document.hasFocus();

  const load = useCallback(async function load(previous?: DirectoryProgress, refresh = false): Promise<void> {
    if (!foreground() || pending.current || resolvingRequest.current) return;
    const current = ++generation.current;
    const seekUnread = activeUnreadOnly.current;
    const query = activeSearch.current;
    const online = activeOnlineOnly.current;
    const mayContinue = () => generation.current === current && foreground();
    const superseded = () => !seekUnread && refreshQueued.current && !refreshBlocked.current;
    let checkpoint: DirectoryPage | undefined = previous;
    const seenCursors = new Set(previous?.seenCursors);
    const rows = new Map((previous?.rows ?? []).map(row => [directoryRowKey(row), row]));
    pending.current = true;
    continuationNeedsRetry.current = false;
    setContinuationFailed(false);
    if (previous || refresh) setLoadingMore(true);
    else setView({ status: 'loading' });
    try {
      while (mayContinue()) {
        const cursor = checkpoint?.nextCursor ?? null;
        const result = online ? await list(cursor, undefined, query || undefined, true) :
          await (query ? list(cursor, undefined, query) : list(cursor));
        if (!mayContinue()) return;
        if (result.status === 'locked' || result.status === 'storage-uninitialized') {
          refreshQueued.current = false;
          activeSearch.current = '';
          activeOnlineOnly.current = false;
          setSearchText('');
          setOnlineOnly(false);
          setView({ status: result.status });
          return;
        }
        // A local activity wake stays queued until the active unread scan reaches
        // a result. Restarting at page one on every wake can hide every later hit.
        if (superseded()) return;
        if (result.status !== 'ready' || (result.nextCursor !== null &&
            (!result.nextCursor || result.nextCursor === cursor || seenCursors.has(result.nextCursor)))) {
          throw new Error('Invalid Friends directory continuation');
        }
        const now = Date.now();
        const visibleUnread = (row: FriendsDirectoryRow | undefined) => row !== undefined && isUnread(row) &&
          rowDeadline(row) > now && (!online || 'onlineUntilMs' in row);
        const foundUnread = seekUnread && result.rows.some(row => visibleUnread(row) && !visibleUnread(rows.get(row.peerId)));
        for (const row of result.rows) rows.set(directoryRowKey(row), row);
        if (result.nextCursor !== null) seenCursors.add(result.nextCursor);
        checkpoint = result;
        if (!seekUnread || !activeUnreadOnly.current || foundUnread || result.nextCursor === null || refreshBlocked.current) {
          setNow(value => Math.max(value, now));
          setView({ ...checkpoint, rows: [...rows.values()], seenCursors });
          return;
        }
      }
    } catch {
      if (mayContinue() && !superseded()) {
        if (checkpoint && seekUnread) {
          continuationNeedsRetry.current = true;
          setNow(value => Math.max(value, Date.now()));
          setView({ ...checkpoint, rows: [...rows.values()], seenCursors });
          setContinuationFailed(true);
        } else setView({ status: 'unavailable' });
      }
    } finally {
      if (generation.current === current) {
        pending.current = false;
        setLoadingMore(false);
        if (refreshQueued.current && !refreshBlocked.current && !continuationNeedsRetry.current &&
            refreshForeground.current && foreground()) {
          refreshQueued.current = false;
          void load(undefined, true);
        }
      }
    }
  }, [list]);

  useLayoutEffect(() => {
    activeUnreadOnly.current = unreadOnly === true;
  }, [unreadOnly]);

  useLayoutEffect(() => {
    function clear() {
      generation.current++;
      pending.current = false;
      continuationNeedsRetry.current = false;
      resolvingRequest.current = false;
      refreshQueued.current = false;
      setLoadingMore(false);
      setContinuationFailed(false);
      setResolving(false);
      setNotice(null);
      setConfirmingLocal(null);
      restoreLockedAction.current = false;
      activeSearch.current = '';
      activeOnlineOnly.current = false;
      setSearchText('');
      setOnlineOnly(false);
      setView({ status: 'locked' });
    }
    function focus() {
      if (!foreground()) return;
      refreshForeground.current = true;
      void load();
    }
    function blur() {
      refreshForeground.current = false;
      clear();
    }
    function visibilityChanged() {
      if (document.hidden) blur();
      else focus();
    }
    const unsubscribe = onClear(clear);
    window.addEventListener('blur', blur);
    window.addEventListener('focus', focus);
    document.addEventListener('visibilitychange', visibilityChanged);
    focus();
    return () => {
      generation.current++;
      pending.current = false;
      refreshForeground.current = false;
      refreshQueued.current = false;
      unsubscribe();
      window.removeEventListener('blur', blur);
      window.removeEventListener('focus', focus);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [load, onClear]);

  useLayoutEffect(() => onChanged?.(() => {
    if (!refreshForeground.current || !foreground()) return;
    if (pending.current || resolvingRequest.current || refreshBlocked.current || continuationNeedsRetry.current) {
      refreshQueued.current = true;
      return;
    }
    void load(undefined, true);
  }), [load, onChanged]);

  useLayoutEffect(() => {
    refreshBlocked.current = refreshPaused;
    if (!refreshPaused && refreshQueued.current && !pending.current && !resolvingRequest.current && !continuationNeedsRetry.current &&
        refreshForeground.current && foreground()) {
      refreshQueued.current = false;
      void load(undefined, true);
    }
  }, [load, refreshPaused]);

  async function resolve(peerId: string, token: string, kind: 'accept' | 'decline') {
    if (!onResolve || pending.current || resolvingRequest.current || !foreground()) return;
    const current = generation.current;
    const mayDisplay = () => current === generation.current && foreground();
    resolvingRequest.current = true;
    setResolving(true);
    setNotice(null);
    let refresh = false;
    let opening = false;
    try {
      const result = await onResolve(peerId, token, kind);
      if (!mayDisplay()) return;
      if (result.status === 'locked' || result.status === 'identity-required') {
        restoreLockedAction.current = true;
        setView({ status: 'locked' });
      }
      else if (result.status === 'queued' && kind === 'accept' && onAccepted) {
        onAccepted(peerId);
        opening = true;
      } else if (result.status === 'queued' || result.status === 'none') {
        setNotice(result.status === 'queued' ? 'queued' : 'stale');
        refresh = true;
      } else setNotice('failed');
    } catch {
      if (mayDisplay()) setNotice('failed');
    } finally {
      if (mayDisplay()) {
        resolvingRequest.current = false;
        setResolving(false);
        if (!opening && (refresh || refreshQueued.current)) {
          refreshQueued.current = false;
          void load(undefined, true);
        }
      }
    }
  }

  async function cancelLocal(peerId: string, token: string) {
    if (!onCancelLocal || pending.current || resolvingRequest.current || !foreground()) return;
    if (confirmingLocal !== token) { setConfirmingLocal(token); return; }
    const current = generation.current;
    const mayDisplay = () => current === generation.current && foreground();
    resolvingRequest.current = true;
    setResolving(true);
    setConfirmingLocal(null);
    setNotice(null);
    try {
      const result = await onCancelLocal(peerId, token);
      if (!mayDisplay()) return;
      if (result.status === 'locked' || result.status === 'identity-required') {
        restoreLockedAction.current = true;
        setView({ status: 'locked' });
      }
      else {
        setNotice(result.status === 'cancelled' ? 'local-cancelled' :
          result.status === 'already-prepared' ? 'local-prepared' :
            result.status === 'none' || result.status === 'invalid-request' ? 'stale' : 'local-failed');
      }
    } catch { if (mayDisplay()) setNotice('local-failed'); }
    finally {
      if (mayDisplay()) {
        resolvingRequest.current = false;
        setResolving(false);
        void load(undefined, true);
      }
    }
  }

  useEffect(() => {
    if ((notice === 'queued' || notice === 'stale' || notice === 'local-cancelled' || notice === 'local-prepared') && foreground())
      noticeRef.current?.focus();
  }, [notice]);

  useEffect(() => {
    if (view.status === 'locked' && restoreLockedAction.current && foreground()) {
      restoreLockedAction.current = false;
      directoryRef.current?.querySelector<HTMLButtonElement>('button[data-friends-locked-refresh]')?.focus();
    }
  }, [view.status]);

  const rows = view.status === 'ready' ? view.rows.filter(row => rowDeadline(row) > now &&
    (!onlineOnly || 'onlineUntilMs' in row)) : [];
  const visibleRows = unreadOnly ? rows.filter(isUnread) : rows;
  const deadline = rows.reduce((earliest, row) => Math.min(earliest, rowDeadline(row)), Infinity);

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

  function applySearch(query: string) {
    if (!foreground() || pending.current || resolvingRequest.current || refreshBlocked.current) return;
    activeSearch.current = query;
    setSearchText(query);
    void load();
  }

  function applyOnlineFilter(value: boolean) {
    if (!foreground() || pending.current || resolvingRequest.current || refreshBlocked.current ||
        activeOnlineOnly.current === value) return;
    activeOnlineOnly.current = value;
    setOnlineOnly(value);
    void load();
  }

  function toggleUnreadOnly() {
    if (!onUnreadOnlyChange || !foreground() || resolvingRequest.current || refreshBlocked.current) return;
    const enabled = !activeUnreadOnly.current;
    if (enabled && pending.current) return;
    activeUnreadOnly.current = enabled;
    onUnreadOnlyChange(enabled);
    if (enabled && view.status === 'ready' && view.nextCursor !== null && !rows.some(isUnread)) void load(view);
  }

  return <div ref={directoryRef} className="friends-directory">
    {notice === 'queued' && <p ref={noticeRef} tabIndex={-1} role="status">{t('Ответ на запрос добавлен в очередь.')}</p>}
    {notice === 'stale' && <p ref={noticeRef} tabIndex={-1} role="status">{t('Запрос больше недоступен.')}</p>}
    {notice === 'failed' && <p className="text-error" role="alert">{t('Не удалось ответить на запрос.')}</p>}
    {notice === 'local-cancelled' && <p ref={noticeRef} tabIndex={-1} role="status">{t('Локальный запрос отменён до подготовки пакета.')}</p>}
    {notice === 'local-prepared' && <p ref={noticeRef} tabIndex={-1} role="status">{t('Пакет уже подготовлен. Запрос мог быть доставлен; локальная отмена недоступна.')}</p>}
    {notice === 'local-failed' && <p className="text-error" role="alert">{t('Не удалось отменить локальный запрос.')}</p>}
    {view.status === 'locked' && <Button data-friends-locked-refresh type="button" onClick={() => void load()}>{t('Обновить список')}</Button>}
    {view.status === 'loading' && <p role="status">{t('Загружаем список…')}</p>}
    {view.status === 'unavailable' && <>
      <p role="status">{t('Список пока недоступен.')}</p>
      <Button type="button" onClick={() => void load()}>{t('Повторить')}</Button>
    </>}
    {view.status === 'storage-uninitialized' && <>
      <p role="status">{t('Защищённое хранилище для этого профиля ещё не создано.')}</p>
      <Button type="button" onClick={() => void load()}>{t('Обновить список')}</Button>
    </>}
    {kind === 'friends' && (view.status === 'ready' || view.status === 'loading' || onlineOnly && view.status === 'unavailable') &&
      <div className="friends-directory-filter" role="group" aria-label={t('Фильтр по статусу друзей')}>
        <Button type="button" aria-pressed={!onlineOnly} disabled={loadingMore || resolving || refreshPaused || view.status === 'loading'}
          onClick={() => applyOnlineFilter(false)}>{t('Все друзья')}</Button>
        <Button type="button" aria-pressed={onlineOnly} disabled={loadingMore || resolving || refreshPaused || view.status === 'loading'}
          onClick={() => applyOnlineFilter(true)}>{t('В сети')}</Button>
      </div>}
    {(view.status === 'ready' || view.status === 'loading' || activeSearch.current && view.status === 'unavailable') &&
      <form className="friends-directory-search" role="search" aria-label={t('Поиск по профилям')} onSubmit={event => {
        event.preventDefault();
        applySearch(searchText.trim());
      }}>
        <input ref={searchInput} type="search" value={searchText} maxLength={64} aria-label={t('Поиск по профилям')}
          placeholder={t(kind === 'friends' ? 'Псевдоним или ID профиля' : 'ID профиля')}
          autoComplete="off" spellCheck={false} onChange={event => setSearchText(event.target.value)}/>
        <Button type="submit" disabled={view.status === 'loading' || loadingMore || resolving || refreshPaused}>{t('Найти')}</Button>
        {(searchText || activeSearch.current) && <Button type="button" disabled={view.status === 'loading' || loadingMore || resolving || refreshPaused}
          onClick={() => { applySearch(''); searchInput.current?.focus(); }}>{t('Сбросить поиск')}</Button>}
      </form>}
    {onUnreadOnlyChange && (view.status === 'ready' || view.status === 'loading' && unreadOnly) &&
      <Button type="button" aria-pressed={unreadOnly ?? false} disabled={!unreadOnly && loadingMore}
        onClick={toggleUnreadOnly}>{t('Только непрочитанные')}</Button>}
    {view.status === 'ready' && <>
      {visibleRows.length > 0 && <ul className="friends-directory-rows"
        onKeyDown={kind === 'friends' && onOpen ? navigateConversationRows : undefined}>{visibleRows.map((row, rowIndex) => {
        const alias = kind === 'friends' && 'alias' in row ? row.alias : undefined;
        const unread = kind === 'friends' && 'unread' in row ? row.unread ?? 0 : 0;
        const countId = unread > 0 ? id + '-unread-' + row.peerId : undefined;
        const favoriteId = kind === 'friends' && 'favorite' in row && row.favorite ? id + '-favorite-' + row.peerId : undefined;
        const blockedId = kind === 'blocked' ? id + '-blocked-' + row.peerId : undefined;
        const actionToken = 'direction' in row && row.direction === 'incoming' ? row.actionToken : undefined;
        const favoriteBadge = favoriteId && <span id={favoriteId} className="friends-directory-favorite" role="img" aria-label={t('Избранное')}>
          <Icon name="star" size={14}/>
        </span>;
        const unreadBadge = countId && <span id={countId} className="friends-directory-unread" role="img"
          aria-label={t('Непрочитанных сообщений: {0}', unread)}>{unread > 99 ? '99+' : unread}</span>;
        if (kind === 'friends' && onOpen) {
          // Keep loaded conversations usable while a later page or background refresh is pending.
          const preview = 'preview' in row ? row.preview : undefined;
          const date = preview?.atMs === undefined ? undefined : new Date(preview.atMs);
          const timestamp = date && !Number.isNaN(date.getTime()) ? date : undefined;
          const timeId = timestamp ? id + '-time-' + row.peerId : undefined;
          const bodyId = preview || alias ? id + '-body-' + row.peerId : undefined;
          const description = [bodyId, timeId, favoriteId, countId].filter(Boolean).join(' ') || undefined;
          return <li key={row.peerId}>
            <Button type="button" className="friends-directory-conversation"
              aria-current={selectedPeerId === row.peerId ? 'page' : undefined}
              aria-label={alias ? alias + ', ' + row.peerId : row.peerId}
              aria-describedby={description} data-friends-conversation
              onClick={() => onOpen(row.peerId)}>
              <Avatar name={alias || shortFriendsId(row.peerId)}/>
              <bdi dir={alias ? 'auto' : 'ltr'} title={alias || row.peerId}
                className={alias ? 'friends-directory-name friends-directory-alias' : 'friends-directory-name'}>{alias || shortFriendsId(row.peerId)}</bdi>
              {preview ? <span id={bodyId} className="friends-directory-preview">
                {preview.deliveryStatus && <FriendsDeliveryIcon status={preview.deliveryStatus} waitingForDevices={preview.waitingForDevices}/>}
                <bdi dir="auto">{preview.text || t('Сообщение')}</bdi>
              </span> : alias && <bdi id={bodyId} dir="ltr" title={row.peerId}
                className="friends-directory-profile">{shortFriendsId(row.peerId)}</bdi>}
              {favoriteBadge}
              {timestamp && <time id={timeId} className="friends-directory-time" dateTime={timestamp.toISOString()}
                title={timestamp.toLocaleString(language)}>{timestamp.toDateString() === new Date(now).toDateString()
                  ? timestamp.toLocaleTimeString(language, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })
                  : timestamp.toLocaleDateString(language, { day: 'numeric', month: 'numeric' })}</time>}
              {unreadBadge}
            </Button>
          </li>;
        }
        const publicId = <bdi dir="ltr" id={blockedId}>{row.peerId}</bdi>;
        const label = alias ? <bdi className="friends-directory-alias">{alias}</bdi> : publicId;
        return <li key={directoryRowKey(row)}>
          {label}
          {alias && publicId}
          {favoriteBadge}
          {unreadBadge}
          {'direction' in row && <span>{t(row.direction === 'incoming' ? 'Входящий запрос' : 'Исходящий запрос')}</span>}
          {'pendingLocal' in row && row.pendingLocal && <span>{t('Пакет ещё не подготовлен')}</span>}
          {kind === 'requests' && onResolve && actionToken &&
            <div className="friends-request-actions">
              <Button type="button" disabled={resolving || loadingMore}
                aria-label={t('Принять запрос от {0}', row.peerId)}
                onClick={() => void resolve(row.peerId, actionToken, 'accept')}>{t('Принять запрос')}</Button>
              <Button type="button" disabled={resolving || loadingMore}
                aria-label={t('Отклонить запрос от {0}', row.peerId)}
                onClick={() => void resolve(row.peerId, actionToken, 'decline')}>{t('Отклонить запрос')}</Button>
            </div>}
          {kind === 'requests' && onCancelLocal && 'pendingLocal' in row && row.pendingLocal && row.cancelToken &&
            <div className="friends-request-actions" onKeyDown={event => {
              if (event.key === 'Escape' && confirmingLocal === row.cancelToken) {
                event.preventDefault();
                setConfirmingLocal(null);
              }
            }}>
              {confirmingLocal === row.cancelToken && <span>{t('Отмена удалит только этот локальный запрос до отправки.')}</span>}
              <Button type="button" disabled={resolving || loadingMore}
                aria-label={t(confirmingLocal === row.cancelToken ? 'Подтвердить отмену локального запроса {0} для {1}' :
                  'Отменить локальный запрос {0} для {1}', rowIndex + 1, row.peerId)}
                onClick={() => void cancelLocal(row.peerId, row.cancelToken!)}>{t(confirmingLocal === row.cancelToken
                  ? 'Подтвердить локальную отмену' : 'Отменить запрос')}</Button>
              {confirmingLocal === row.cancelToken && <Button type="button" onClick={() => setConfirmingLocal(null)}>
                {t('Оставить запрос')}
              </Button>}
            </div>}
          {kind === 'blocked' && onUnblock && <Button type="button" disabled={loadingMore}
            aria-haspopup="dialog" aria-describedby={blockedId} onClick={event => onUnblock(row.peerId, event.currentTarget)}>
            {t('Разблокировать контакт')}
          </Button>}
        </li>;
      })}</ul>}
      {!visibleRows.length && unreadOnly && !continuationFailed && <p role="status">
        {t(loadingMore ? 'Загружаем список…' : view.nextCursor === null ? 'Непрочитанных диалогов пока нет.' : 'В загруженных диалогах нет непрочитанных сообщений.')}
      </p>}
      {!rows.length && !unreadOnly && view.nextCursor === null && <p role="status">
        {t(onlineOnly ? 'Нет друзей с актуальным статусом.' : activeSearch.current ? 'Подходящих профилей нет.' : kind === 'blocked' ? 'Нет заблокированных контактов.' : kind === 'requests' ? 'Активных запросов пока нет.' :
          hiddenOnly ? 'Скрытых диалогов пока нет.' : 'Подтверждённых друзей пока нет.')}
      </p>}
      {continuationFailed && <p role="alert">{t('Список пока недоступен.')}</p>}
      {view.nextCursor !== null && <Button type="button" disabled={loadingMore} onClick={() => void load(view)}>
        {t(continuationFailed ? 'Повторить' : 'Показать ещё')}
      </Button>}
    </>}
  </div>;
}
