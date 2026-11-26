import { useId, useLayoutEffect, useRef, useState } from 'react';
import { FriendsDirectory, type FriendsDirectoryAccess } from './FriendsDirectory';
import { t } from './i18n';
import { Button } from './ui/Button';

export type FriendsHistoryAccess = {
  list(cursor: string | null): Promise<FriendsConversationPage>;
  read(peerId: string, cursor: string | null): Promise<FriendsHistoryPage>;
  open?(peerId: string, cursor: string | null): Promise<FriendsOpenConversationPage>;
  resume?(): Promise<FriendsOpenConversationPage>;
  initialize?(): Promise<FriendsStorageInitialization>;
  onClear(callback: () => void): () => void;
};

type Page = { cursor: string | null; status: 'loading' | 'ready' | 'error' | 'uninitialized' };
type ListView = Page & { kind: 'list'; peers: string[] };
type HistoryView = Page & { kind: 'history' | 'conversation'; peerId: string; items: Extract<FriendsHistoryPage, { status: 'ready' }>['items'] };
type View = ListView | HistoryView;

function listView(status: Page['status']): ListView {
  return { kind: 'list', peers: [], cursor: null, status };
}

export function FriendsConversations({ list, read, open, resume, initialize, onClear, contacts }: FriendsHistoryAccess & {
  contacts?: FriendsDirectoryAccess;
}) {
  const [view, setView] = useState<View | null>(null);
  const [checkingResume, setCheckingResume] = useState(Boolean(open && resume));
  const heading = useRef<HTMLHeadingElement>(null);
  const archive = useRef<HTMLDivElement>(null);
  const restoreFocus = useRef(false);
  const request = useRef(0);
  const pending = useRef(false);
  const id = useId();
  const screen = view?.kind;

  useLayoutEffect(() => {
    let active = true;
    function clear() {
      request.current++;
      pending.current = false;
      restoreFocus.current = false;
      setCheckingResume(false);
      setView(null);
    }
    function visibilityChanged() {
      if (document.hidden) clear();
    }
    const unsubscribe = onClear(clear);
    window.addEventListener('blur', clear);
    document.addEventListener('visibilitychange', visibilityChanged);
    if (open && resume) {
      const current = ++request.current;
      queueMicrotask(async () => {
        if (!active || current !== request.current) return;
        try {
          if (document.hidden || !document.hasFocus()) return;
          const page = await resume();
          if (current === request.current && !document.hidden && document.hasFocus() && page.status === 'ready') {
            setView({ kind: 'conversation', peerId: page.peerId, items: page.items, cursor: page.nextCursor, status: 'ready' });
          }
        } catch {
          // A failed resume leaves Friends available.
        } finally {
          if (current === request.current) setCheckingResume(false);
        }
      });
    }
    return () => {
      active = false;
      request.current++;
      pending.current = false;
      unsubscribe();
      window.removeEventListener('blur', clear);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [onClear, open, resume]);

  useLayoutEffect(() => {
    if (screen) heading.current?.focus();
    else if (restoreFocus.current) archive.current?.querySelector('button')?.focus();
    restoreFocus.current = false;
  }, [screen]);

  function close() {
    request.current++;
    pending.current = false;
    restoreFocus.current = true;
    setView(null);
  }

  async function load(next: View, provision?: FriendsHistoryAccess['initialize']) {
    if (pending.current || document.hidden || !document.hasFocus()) return;
    pending.current = true;
    const current = ++request.current;
    setView({ ...next, status: 'loading' });

    function mayDisplay() {
      if (current !== request.current) return false;
      if (document.hidden || !document.hasFocus()) {
        setView(null);
        return false;
      }
      return true;
    }

    function showFailure(status: Exclude<FriendsHistoryPage, { status: 'ready' }>['status']) {
      if (status === 'locked') setView(null);
      else if (status === 'identity-required') close();
      else if (status === 'busy') setView({ ...next, status: 'error' });
      else if (next.kind === 'conversation') setView({ ...next, items: [], cursor: null, status: 'error' });
      else setView(listView(status === 'storage-uninitialized' && initialize ? 'uninitialized' : 'error'));
    }

    try {
      if (provision) {
        const result = await provision();
        if (!mayDisplay()) return;
        if (result.status !== 'initialized') {
          showFailure(result.status);
          return;
        }
      }
      if (next.kind === 'list') {
        const page = await list(next.cursor);
        if (!mayDisplay()) return;
        if (page.status !== 'ready') {
          showFailure(page.status);
          return;
        }
        setView({ kind: 'list', peers: [...new Set([...next.peers, ...page.peers])],
          cursor: page.nextCursor, status: 'ready' });
      } else {
        const page = next.kind === 'conversation'
          ? await open?.(next.peerId, next.cursor)
          : await read(next.peerId, next.cursor);
        if (!mayDisplay()) return;
        if (!page || page.status === 'none' || ('peerId' in page && page.peerId !== next.peerId)) {
          close();
          return;
        }
        if (page.status !== 'ready') {
          showFailure(page.status);
          return;
        }
        const seen = new Set(next.items.map(item => item.messageId));
        setView({ kind: next.kind, peerId: next.peerId,
          items: [...next.items, ...page.items.filter(item => !seen.has(item.messageId))],
          cursor: page.nextCursor, status: 'ready' });
      }
    } catch {
      if (mayDisplay()) showFailure('unavailable');
    } finally {
      if (current === request.current) pending.current = false;
    }
  }

  function showList() {
    void load(listView('loading'));
  }

  if (checkingResume) return <p role="status">{t('Загружаем историю…')}</p>;

  return <>
    {!view && contacts && <FriendsDirectory kind="friends" {...contacts} onOpen={open && (peerId => void load({
      kind: 'conversation', peerId, items: [], cursor: null, status: 'loading',
    }))}/>}
    <div className="friends-conversations" ref={archive}>
      {screen !== 'conversation' && <Button type="button" aria-expanded={view !== null} aria-controls={view ? id : undefined}
        onClick={() => {
          if (view) close();
          else showList();
        }}>{t('Личные диалоги')}</Button>}
      {view && <section id={id} aria-labelledby={id + '-title'}>
        <h3 id={id + '-title'} ref={heading} tabIndex={-1}>
          {t(view.kind === 'list' ? 'Диалоги с входящими сообщениями' : 'Входящие сообщения')}
        </h3>
        <div className="friends-conversations-actions">
          {view.kind === 'history' && <Button type="button" aria-disabled={view.status === 'loading' || undefined}
            onClick={showList}>{t('Назад к диалогам')}</Button>}
          <Button type="button" onClick={close}>{t(view.kind === 'conversation' && contacts ? 'Друзья' : 'Закрыть')}</Button>
        </div>
        {view.kind === 'list' && view.peers.length > 0 && <ul className="friends-conversations-peers">
          {view.peers.map(peerId => <li key={peerId}>
            <Button type="button" aria-disabled={view.status === 'loading' || undefined} onClick={() => void load({
              kind: 'history', peerId, items: [], cursor: null, status: 'loading',
            })}>{peerId}</Button>
          </li>)}
        </ul>}
        {view.kind !== 'list' && <>
          <p className="friends-conversations-peer" dir="ltr">{view.peerId}</p>
          {view.items.length > 0 && <ol className="friends-conversations-messages">
            {view.items.map(item => <li key={item.messageId} dir="auto">{item.text}</li>)}
          </ol>}
        </>}
        {view.status === 'loading' && <p role="status">{t('Загружаем историю…')}</p>}
        {view.status === 'ready' && view.cursor === null &&
          (view.kind === 'list' ? view.peers.length === 0 : view.items.length === 0) &&
          <p role="status">{t('Сохранённых входящих сообщений пока нет.')}</p>}
        {view.status === 'uninitialized' && <>
          <p role="status">{t('Защищённое хранилище для этого профиля ещё не создано.')}</p>
          <Button type="button" onClick={() => void load(listView('loading'), initialize)}>
            {t('Создать хранилище')}
          </Button>
        </>}
        {view.status === 'error' && <p role="status">{t('Локальная история недоступна.')}</p>}
        {view.status === 'error' && <Button type="button" onClick={() => void load(view)}>{t('Повторить')}</Button>}
        {view.status !== 'error' && view.cursor !== null &&
          <Button type="button" aria-disabled={view.status === 'loading' || undefined} onClick={() => void load(view)}>{t('Показать ещё')}</Button>}
      </section>}
    </div>
  </>;
}
