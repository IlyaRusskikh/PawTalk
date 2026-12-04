import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Icon } from './Controls';
import { Modal } from './Modal';
import { Button } from './ui/Button';
import { t, useLanguage } from './i18n';

type SearchHistory = NonNullable<NonNullable<Window['desktop']>['searchFriendsHistory']>;
type SearchResults = Extract<Awaited<ReturnType<SearchHistory>>, { status: 'ready' }>;
type SearchProgress = SearchResults & { seenCursors: ReadonlySet<string> };
export type FriendsHistorySearchTarget = FriendsReplyTarget & { peerId: string };
const queryLimit = 160;
const attachmentKinds = [
  { value: 'image', label: 'Изображение' },
  { value: 'video', label: 'Видео' },
  { value: 'file', label: 'Файл' },
] as const;

function localDateStart(value: string, nextDay = false): number | null {
  if (!value) return null;
  const [year, month, day] = value.split('-').map(Number);
  const date = new Date(0);
  date.setHours(0, 0, 0, 0);
  date.setFullYear(year, month - 1, day);
  if (date.getFullYear() !== year || date.getMonth() !== month - 1 || date.getDate() !== day) return NaN;
  if (nextDay) {
    date.setDate(date.getDate() + 1);
    date.setHours(0, 0, 0, 0);
  }
  return date.getTime();
}

export function FriendsRailSearchButton({ host, busy, onOpen }: {
  host: HTMLElement;
  busy?: boolean;
  onOpen(button: HTMLButtonElement): void;
}) {
  return createPortal(<button type="button" className="member-channel friends-nav-search"
    aria-haspopup="dialog" aria-disabled={busy || undefined} onClick={event => onOpen(event.currentTarget)}>
    <Icon name="search"/><span>{t('Поиск по истории')}</span>
  </button>, host);
}

export function FriendsRailHistorySearch({ host, search, onClear }: {
  host: HTMLElement;
  search: SearchHistory;
  onClear(callback: () => void): () => void;
}) {
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const dismiss = useCallback(() => {
    trigger.current = null;
    setOpen(false);
  }, []);
  useEffect(() => {
    if (open) return;
    trigger.current?.focus();
    trigger.current = null;
  }, [open]);

  return <>
    <FriendsRailSearchButton host={host} onOpen={button => {
      if (document.hidden || !document.hasFocus()) return;
      trigger.current = button;
      setOpen(true);
    }}/>
    {open && <FriendsHistorySearch peerId={null} search={search} onClear={onClear}
      onClose={() => setOpen(false)} onUnavailable={dismiss} onPrivacyDismiss={dismiss}/>}
  </>;
}

export function FriendsHistorySearch({ peerId, search, onClear, onClose, onUnavailable, onPrivacyDismiss, onOpenResult }: {
  peerId: string | null;
  search: SearchHistory;
  onClear(callback: () => void): () => void;
  onClose(): void;
  onUnavailable(): void;
  onPrivacyDismiss?(): void;
  onOpenResult?(result: FriendsHistorySearchTarget): void;
}) {
  const [query, setQuery] = useState('');
  const [sender, setSender] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [linksOnly, setLinksOnly] = useState(false);
  const [attachmentKind, setAttachmentKind] = useState<FriendsHistorySearchFilters['attachmentKind']>();
  const [results, setResults] = useState<SearchProgress | null>(null);
  const [searching, setSearching] = useState(false);
  const [failed, setFailed] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const active = useRef(false);
  const pending = useRef(false);
  const generation = useRef(0);
  const language = useLanguage();
  const errorId = useId();
  const normalizedQuery = query.trim();
  const senderId = sender.trim().toLowerCase();
  const invalidSender = senderId.length > 0 && !/^[0-9a-f]{64}$/.test(senderId);
  const fromMs = localDateStart(from);
  const toMs = localDateStart(to, true);
  const invalidDates = (fromMs !== null && (!Number.isSafeInteger(fromMs) || fromMs <= 0)) ||
    (toMs !== null && (!Number.isSafeInteger(toMs) || toMs <= 0));
  const invalidRange = fromMs !== null && toMs !== null && fromMs >= toMs;
  const filtered = fromMs !== null || toMs !== null || linksOnly || !!senderId || attachmentKind !== undefined;
  const canSearch = !!(normalizedQuery || peerId || filtered) && query.length <= queryLimit &&
    !invalidSender && !invalidDates && !invalidRange;
  const dateError = invalidDates ? t('Введите допустимые даты сообщений.') :
    invalidRange ? t('Дата начала не может быть позже даты окончания.') : null;

  useEffect(() => { input.current?.focus(); }, []);

  const invalidate = useCallback(() => {
    active.current = false;
    generation.current++;
  }, []);

  useLayoutEffect(() => {
    active.current = true;
    setResults(null);
    setFailed(false);
    function dismiss() {
      invalidate();
      onPrivacyDismiss?.();
    }
    function visibilityChanged() {
      if (document.hidden) dismiss();
    }
    const unsubscribe = onClear(dismiss);
    window.addEventListener('blur', dismiss);
    document.addEventListener('visibilitychange', visibilityChanged);
    return () => {
      invalidate();
      unsubscribe();
      window.removeEventListener('blur', dismiss);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [invalidate, onClear, onPrivacyDismiss, peerId]);

  function close() {
    invalidate();
    onClose();
  }

  function resetResults() {
    generation.current++;
    setResults(null);
    setFailed(false);
  }

  async function load(previous?: SearchProgress) {
    if (!canSearch || pending.current || !active.current || document.hidden || !document.hasFocus()) return;
    pending.current = true;
    const current = ++generation.current;
    const mayDisplay = () => active.current && current === generation.current && !document.hidden && document.hasFocus();
    setFailed(false);
    setSearching(true);
    if (!previous) setResults(null);
    const filters = filtered ? {
      fromMs, toMs, linksOnly, ...(senderId && { senderId }), ...(attachmentKind && { attachmentKind }),
    } : undefined;
    const seenCursors = new Set(previous?.seenCursors);
    const earlierItems = previous?.items ?? [];
    let checkpoint = previous ?? null;
    try {
      while (mayDisplay()) {
        const cursor = checkpoint?.nextCursor ?? null;
        const page = filters ? await search(peerId, normalizedQuery, cursor, filters) : await search(peerId, normalizedQuery, cursor);
        if (!mayDisplay()) return;
        if (page.status === 'locked' || page.status === 'identity-required') {
          invalidate();
          onUnavailable();
          return;
        }
        if (page.status !== 'ready' || (page.nextCursor !== null && (!page.nextCursor || seenCursors.has(page.nextCursor)))) {
          throw new Error('Invalid local search continuation');
        }
        if (page.nextCursor !== null) seenCursors.add(page.nextCursor);
        checkpoint = { ...page, items: page.items.length ? [...earlierItems, ...page.items] : earlierItems, seenCursors };
        if (page.items.length || page.nextCursor === null) {
          setResults(checkpoint);
          return;
        }
      }
    } catch {
      if (mayDisplay()) {
        setResults(checkpoint);
        setFailed(true);
      }
    } finally {
      pending.current = false;
      if (active.current) setSearching(false);
    }
  }

  return <Modal className="friends-history-search" title={t(peerId === null ? 'Поиск по истории' : 'Поиск в диалоге')}
    onClose={close} error={failed ? t('Не удалось выполнить поиск.') : undefined}>
    <form onSubmit={event => { event.preventDefault(); void load(); }}>
      <div className="form-fields">
        <label>{t('Поисковый запрос')}
          <input ref={input} value={query} maxLength={queryLimit} autoComplete="off" spellCheck={false} dir="auto"
            onChange={event => {
              setQuery(event.target.value);
              resetResults();
            }}/>
        </label>
        <label>{t('ID отправителя')}
          <input value={sender} maxLength={128} autoComplete="off" spellCheck={false} dir="ltr"
            aria-invalid={invalidSender || undefined} aria-describedby={invalidSender ? errorId + '-sender' : undefined}
            onChange={event => {
              setSender(event.target.value);
              resetResults();
            }}/>
        </label>
        {invalidSender && <p id={errorId + '-sender'} className="text-error" role="alert">
          {t('Введите полный ID отправителя из 64 шестнадцатеричных символов.')}
        </p>}
        <div className="friends-history-search-dates">
          <label>{t('Дата сообщения с')}
            <input type="date" value={from} aria-invalid={invalidDates || invalidRange || undefined}
              aria-describedby={dateError ? errorId + '-date' : errorId + '-timezone'} onChange={event => {
                setFrom(event.target.value);
                resetResults();
              }}/>
          </label>
          <label>{t('Дата сообщения по')}
            <input type="date" value={to} aria-invalid={invalidDates || invalidRange || undefined}
              aria-describedby={dateError ? errorId + '-date' : errorId + '-timezone'} onChange={event => {
                setTo(event.target.value);
                resetResults();
              }}/>
          </label>
        </div>
        {dateError ? <p id={errorId + '-date'} className="text-error" role="alert">{dateError}</p> :
          <p id={errorId + '-timezone'}>{t('Даты сообщений указаны по местному времени.')}</p>}
        <label>{t('Тип вложения')}
          <select value={attachmentKind ?? ''} onChange={event => {
            const value = event.currentTarget.value;
            setAttachmentKind(attachmentKinds.find(kind => kind.value === value)?.value);
            resetResults();
          }}>
            <option value="">{t('Любой тип')}</option>
            {attachmentKinds.map(kind => <option key={kind.value} value={kind.value}>{t(kind.label)}</option>)}
          </select>
        </label>
        <label className="friends-history-search-links">
          <input type="checkbox" checked={linksOnly} onChange={event => {
            setLinksOnly(event.target.checked);
            resetResults();
          }}/>
          {t('Только сообщения со ссылками')}
        </label>
      </div>
      {searching && <p role="status">{t('Ищем сообщения…')}</p>}
      {results?.items.length ? <ol className="friends-history-search-results">
        {results.items.map(item => {
          const outgoing = item.direction === 'outgoing';
          const timestamp = outgoing ? item.sentAtMs : item.receivedAtMs;
          const date = typeof timestamp === 'number' && Number.isSafeInteger(timestamp) ? new Date(timestamp) : null;
          return <li key={`${item.peerId}:${item.direction ?? 'incoming'}:${item.messageId}`}>
            {peerId === null && <bdi className="friends-history-search-peer" dir="ltr">{item.peerId}</bdi>}
            {outgoing && <span>{t('Исходящее')}</span>}
            {date && !Number.isNaN(date.getTime()) && <time dateTime={date.toISOString()}>{date.toLocaleString(language)}</time>}
            <p dir="auto">{item.text}</p>
            {onOpenResult && <Button type="button" disabled={searching} onClick={() => {
              if (!pending.current && active.current && !document.hidden && document.hasFocus()) {
                onOpenResult({ peerId: item.peerId, messageId: item.messageId, direction: item.direction ?? 'incoming' });
              }
            }}>{t('Открыть сообщение в истории')}</Button>}
          </li>;
        })}
      </ol> : null}
      {results?.nextCursor === null && !results.items.length && <p role="status">{t('Ничего не найдено.')}</p>}
      {failed ? <Button type="button" disabled={searching} onClick={() => void load(results ?? undefined)}>{t('Повторить')}</Button> :
        results?.nextCursor && <Button type="button" disabled={searching} onClick={() => void load(results)}>{t('Показать ещё')}</Button>}
      <div className="modal-actions">
        <Button type="button" onClick={close}>{t('Закрыть')}</Button>
        <Button type="submit" variant="primary" disabled={searching || !canSearch}>
          {t('Найти')}
        </Button>
      </div>
    </form>
  </Modal>;
}
