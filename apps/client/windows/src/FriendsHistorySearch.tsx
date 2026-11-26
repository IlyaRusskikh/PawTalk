import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { Modal } from './Modal';
import { Button } from './ui/Button';
import { t } from './i18n';

type SearchHistory = NonNullable<NonNullable<Window['desktop']>['searchFriendsHistory']>;
type SearchResults = Extract<Awaited<ReturnType<SearchHistory>>, { status: 'ready' }>;
const queryLimit = 160;

export function FriendsHistorySearch({ peerId, search, onClear, onClose, onUnavailable }: {
  peerId: string | null;
  search: SearchHistory;
  onClear(callback: () => void): () => void;
  onClose(): void;
  onUnavailable(): void;
}) {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<SearchResults | null>(null);
  const [searching, setSearching] = useState(false);
  const [failed, setFailed] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const active = useRef(false);
  const pending = useRef(false);
  const generation = useRef(0);
  const normalizedQuery = query.trim();

  useEffect(() => { input.current?.focus(); }, []);

  useLayoutEffect(() => {
    active.current = true;
    function invalidate() {
      active.current = false;
      generation.current++;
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

  async function load(previous?: SearchResults) {
    if (!normalizedQuery || query.length > queryLimit || pending.current ||
        !active.current || document.hidden || !document.hasFocus()) return;
    pending.current = true;
    const current = ++generation.current;
    const mayDisplay = () => active.current && current === generation.current && !document.hidden && document.hasFocus();
    setFailed(false);
    setSearching(true);
    if (!previous) setResults(null);
    try {
      const page = await search(peerId, normalizedQuery, previous?.nextCursor ?? null);
      if (!mayDisplay()) return;
      if (page.status === 'locked' || page.status === 'identity-required') {
        onUnavailable();
      } else if (page.status === 'ready') {
        setResults({ ...page, items: [...(previous?.items ?? []), ...page.items] });
      } else {
        setFailed(true);
      }
    } catch {
      if (mayDisplay()) setFailed(true);
    } finally {
      pending.current = false;
      if (active.current) setSearching(false);
    }
  }

  return <Modal className="friends-history-search" title={t(peerId === null ? 'Поиск по истории' : 'Поиск в диалоге')}
    onClose={onClose} error={failed ? t('Не удалось выполнить поиск.') : undefined}>
    <form onSubmit={event => { event.preventDefault(); void load(); }}>
      <div className="form-fields">
        <label>{t('Поисковый запрос')}
          <input ref={input} value={query} maxLength={queryLimit} autoComplete="off" spellCheck={false} dir="auto"
            onChange={event => {
              generation.current++;
              setQuery(event.target.value);
              setResults(null);
              setFailed(false);
            }}/>
        </label>
      </div>
      {searching && <p role="status">{t('Ищем сообщения…')}</p>}
      {results?.items.length ? <ol className="friends-history-search-results">
        {results.items.map(item => <li key={item.peerId + ':' + item.messageId}>
          {peerId === null && <bdi className="friends-history-search-peer" dir="ltr">{item.peerId}</bdi>}
          <p dir="auto">{item.text}</p>
        </li>)}
      </ol> : null}
      {results?.nextCursor === null && !results.items.length && <p role="status">{t('Ничего не найдено.')}</p>}
      {failed ? <Button type="button" disabled={searching} onClick={() => void load(results ?? undefined)}>{t('Повторить')}</Button> :
        results?.nextCursor && <Button type="button" disabled={searching} onClick={() => void load(results)}>
          {t(results.items.length ? 'Показать ещё' : 'Продолжить поиск')}
        </Button>}
      <div className="modal-actions">
        <Button type="button" onClick={onClose}>{t('Закрыть')}</Button>
        <Button type="submit" variant="primary" disabled={searching || !normalizedQuery || query.length > queryLimit}>
          {t('Найти')}
        </Button>
      </div>
    </form>
  </Modal>;
}
