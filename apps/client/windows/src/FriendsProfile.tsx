import { useCallback, useEffect, useLayoutEffect, useRef, useState, type Ref } from 'react';
import { flushSync } from 'react-dom';
import { FriendsConversations, type FriendsHistoryAccess } from './FriendsConversations';
import { FriendsDirectory } from './FriendsDirectory';
import { FriendsContactCardDialog } from './FriendsContactCardDialog';
import { FriendsNotificationDialog } from './FriendsNotificationDialog';
import { t } from './i18n';
import { Button } from './ui/Button';

type ProfileState =
  | { status: 'loading' | 'missing' | 'creating' }
  | { status: 'load-error' | 'create-error'; storageUnavailable: boolean }
  | { status: 'ready'; profileId: string; focusId: boolean };

function storageUnavailable(error: unknown) {
  return error instanceof Error && error.message.includes('SECURE_STORAGE_UNAVAILABLE');
}

type FriendsProfileAccess = {
  load(): Promise<PublicFriendsIdentity | null>;
  history?: FriendsHistoryAccess;
  directory?: {
    contacts: NonNullable<NonNullable<Window['desktop']>['listFriendsContacts']>;
    requests: NonNullable<NonNullable<Window['desktop']>['listFriendsRequests']>;
    onClear(callback: () => void): () => void;
    onChanged?(callback: () => void): () => void;
  };
  create(): Promise<PublicFriendsIdentity>;
  copy?(profileId: string): Promise<void>;
  copyContactCard?(profileId: string): Promise<void>;
  inspectContactCard?(text: string): Promise<FriendsContactCardPreview>;
};

export function getFriendsProfileAccess(): FriendsProfileAccess | null {
  const { getFriendsIdentity, createFriendsIdentity, copyChatText, copyFriendsProfileId, copyFriendsContactCard, inspectFriendsContactCard,
    getFriendsSystemAccess, onFriendsSystemAccessChanged,
    openFriendsConversation, resumeFriendsConversation, markFriendsConversationRead, setFriendsContactAlias,
    setFriendsContactFavorite, setFriendsContactHidden, saveFriendsDraft, searchFriendsHistory, removeFriendsHistoryMessage,
    clearFriendsHistory, setFriendsMessageBookmark, listFriendsMessageBookmarks,
    onFriendsDirectoryChanged, getFriendsNotificationPreferences, setFriendsNotificationPreferences,
    listFriendsConversations, readFriendsHistory, listFriendsContacts, listFriendsRequests, initializeFriendsStorage, onFriendsHistoryCleared } = window.desktop ?? {};
  return typeof getFriendsIdentity === 'function' && typeof createFriendsIdentity === 'function'
    ? {
      load: getFriendsIdentity, create: createFriendsIdentity,
      copy: copyFriendsProfileId ?? (!getFriendsSystemAccess && !onFriendsSystemAccessChanged ? copyChatText : undefined),
      copyContactCard: copyFriendsContactCard, inspectContactCard: inspectFriendsContactCard,
      directory: listFriendsContacts && listFriendsRequests && onFriendsHistoryCleared
        ? { contacts: listFriendsContacts, requests: listFriendsRequests, onClear: onFriendsHistoryCleared,
          onChanged: onFriendsDirectoryChanged } : undefined,
      history: listFriendsConversations && readFriendsHistory && onFriendsHistoryCleared
        ? { list: listFriendsConversations, read: readFriendsHistory, initialize: initializeFriendsStorage,
          open: openFriendsConversation, resume: resumeFriendsConversation, setAlias: setFriendsContactAlias,
          markRead: markFriendsConversationRead, setFavorite: setFriendsContactFavorite, setHidden: setFriendsContactHidden,
          saveDraft: saveFriendsDraft,
          search: searchFriendsHistory, removeMessage: removeFriendsHistoryMessage, clearHistory: clearFriendsHistory,
          setBookmark: setFriendsMessageBookmark, listBookmarks: listFriendsMessageBookmarks,
          notifications: getFriendsNotificationPreferences && setFriendsNotificationPreferences
            ? { get: getFriendsNotificationPreferences, set: setFriendsNotificationPreferences } : undefined,
          onClear: onFriendsHistoryCleared } : undefined,
    }
    : null;
}

type CopyTarget = 'id' | 'card';
type CopyStatus = { status: 'idle' | 'copied' } | { status: 'copying' | 'error'; target: CopyTarget };

export type FriendsPage = 'friends' | 'requests' | 'profile';

export function FriendsProfile({ load, create, copy, copyContactCard, inspectContactCard, history, directory, page, headingRef, onCreated }: FriendsProfileAccess & {
  page: FriendsPage;
  headingRef?: Ref<HTMLHeadingElement>;
  onCreated(): void;
}) {
  const [state, setState] = useState<ProfileState>({ status: 'loading' });
  const [attempt, setAttempt] = useState(0);
  const [copyStatus, setCopyStatus] = useState<CopyStatus>({ status: 'idle' });
  const [inspectingContactCard, setInspectingContactCard] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [conversationOperation, setConversationOperation] = useState<'idle' | 'in-conversation' | 'awaiting-navigation'>('idle');
  const createPending = useRef(false);
  const copyPending = useRef(false);
  const profileInput = useRef<HTMLInputElement>(null);
  const inspectButton = useRef<HTMLButtonElement>(null);
  const restoreInspectFocus = useRef(false);
  const notificationsTrigger = useRef<HTMLButtonElement | null>(null);
  const restoreNotificationsFocus = useRef(false);
  const persistReadMark = history?.markRead;
  const persistFavorite = history?.setFavorite;
  const persistHidden = history?.setHidden;
  const searchHistory = history?.search;
  const notifications = history?.notifications;
  const runConversationOperation = useCallback(async <Result,>(operation: () => Promise<Result>): Promise<Result> => {
    // A navigation click can commit before the scheduled frame's other state updates.
    flushSync(() => setConversationOperation('in-conversation'));
    try {
      return await operation();
    } finally {
      setConversationOperation('idle');
    }
  }, []);
  const markRead = useCallback(async (token: string) =>
    persistReadMark ? runConversationOperation(() => persistReadMark(token)) : { status: 'unavailable' as const },
  [persistReadMark, runConversationOperation]);
  const setFavorite = useCallback(async (peerId: string, favorite: boolean) =>
    persistFavorite ? runConversationOperation(() => persistFavorite(peerId, favorite)) : { status: 'unavailable' as const },
  [persistFavorite, runConversationOperation]);
  const setHidden = useCallback(async (peerId: string, hidden: boolean) =>
    persistHidden ? runConversationOperation(() => persistHidden(peerId, hidden)) : { status: 'unavailable' as const },
  [persistHidden, runConversationOperation]);
  const search = useCallback<NonNullable<FriendsHistoryAccess['search']>>(async (...args) =>
    searchHistory ? runConversationOperation(() => searchHistory(...args)) : { status: 'unavailable' },
  [searchHistory, runConversationOperation]);
  const dismissNotifications = useCallback(() => {
    restoreNotificationsFocus.current = false;
    notificationsTrigger.current = null;
    setNotificationsOpen(false);
  }, []);

  useLayoutEffect(() => {
    if (page !== 'profile') dismissNotifications();
  }, [dismissNotifications, page]);
  useEffect(() => {
    if (notificationsOpen) return;
    if (restoreNotificationsFocus.current) notificationsTrigger.current?.focus();
    restoreNotificationsFocus.current = false;
    notificationsTrigger.current = null;
  }, [notificationsOpen]);

  useLayoutEffect(() => {
    if (page !== 'friends' && conversationOperation === 'in-conversation') setConversationOperation('awaiting-navigation');
  }, [page, conversationOperation]);

  useEffect(() => {
    let active = true;
    void load().then(identity => {
      if (!active) return;
      setState(identity
        ? { status: 'ready', profileId: identity.profileId, focusId: false }
        : { status: 'missing' });
    }, error => {
      if (active) setState({ status: 'load-error', storageUnavailable: storageUnavailable(error) });
    });
    return () => { active = false; };
  }, [load, attempt]);

  useLayoutEffect(() => {
    if (state.status === 'ready' && state.focusId) {
      profileInput.current?.focus();
      profileInput.current?.select();
    }
  }, [state]);

  async function createProfile(button: HTMLButtonElement) {
    if (createPending.current) return;
    createPending.current = true;
    setState({ status: 'creating' });
    try {
      const { profileId } = await create();
      const focusId = document.activeElement === button;
      setState({ status: 'ready', profileId, focusId });
      if (focusId) onCreated();
    } catch (error) {
      setState({ status: 'create-error', storageUnavailable: storageUnavailable(error) });
    } finally {
      createPending.current = false;
    }
  }

  useLayoutEffect(() => {
    if (!inspectingContactCard && restoreInspectFocus.current) {
      restoreInspectFocus.current = false;
      inspectButton.current?.focus();
    }
  }, [inspectingContactCard]);

  async function copyProfile(profileId: string, target: CopyTarget) {
    const copyValue = target === 'card' ? copyContactCard : copy;
    if (!copyValue || copyPending.current) return;
    copyPending.current = true;
    setCopyStatus({ status: 'copying', target });
    try {
      await copyValue(profileId);
      setCopyStatus({ status: 'copied' });
    } catch {
      setCopyStatus({ status: 'error', target });
    } finally {
      copyPending.current = false;
    }
  }

  const title = page === 'profile' ? 'Личный профиль PawTalk' : page === 'requests' ? 'Запросы' : 'Друзья';
  const waitForConversation = (page === 'requests' && conversationOperation !== 'idle') ||
    (page === 'friends' && conversationOperation === 'awaiting-navigation');

  return <section className="home-friends-profile" aria-labelledby="home-friends-title">
    <h1 id="home-friends-title" ref={headingRef} tabIndex={-1}>{t(title)}</h1>
    <div className="form-fields">
      {state.status === 'loading' && <p role="status">{t('Загружаем личный профиль…')}</p>}
      {(state.status === 'load-error' || state.status === 'create-error') &&
        <p className="text-error" role="alert">{state.storageUnavailable ? t('Защищённое хранилище недоступно.') :
          t(state.status === 'load-error' ? 'Не удалось загрузить личный профиль.' : 'Не удалось создать личный профиль.')}</p>}
      {state.status === 'load-error' && <Button type="button" onClick={() => {
        setState({ status: 'loading' });
        setAttempt(value => value + 1);
      }}>{t('Повторить')}</Button>}
      {(state.status === 'missing' || state.status === 'creating' || state.status === 'create-error') &&
        <Button type="button" aria-disabled={state.status === 'creating' || undefined}
          onClick={event => void createProfile(event.currentTarget)}>
          {t(state.status === 'creating' ? 'Создаём личный профиль…' : 'Создать личный профиль')}
        </Button>}
      {state.status === 'ready' && page === 'profile' && <>
        <label>
          {t('ID профиля')}
          <input ref={profileInput} value={state.profileId} readOnly
            onFocus={event => event.currentTarget.select()}/>
        </label>
        {copy && <Button type="button" aria-disabled={copyStatus.status === 'copying' || undefined}
          onClick={() => void copyProfile(state.profileId, 'id')}>
          {t('Скопировать ID профиля')}
        </Button>}
        {copyContactCard && <Button type="button" aria-disabled={copyStatus.status === 'copying' || undefined}
          onClick={() => void copyProfile(state.profileId, 'card')}>
          {t('Скопировать карточку контакта')}
        </Button>}
        {copyStatus.status === 'copying' && copyStatus.target === 'card' &&
          <p role="status">{t('Копируем карточку контакта…')}</p>}
        {copyStatus.status === 'copied' && <p role="status">{t('Скопировано в буфер обмена.')}</p>}
        {copyStatus.status === 'error' && <p className="text-error" role="alert">
          {copyStatus.target === 'card' ? t('Не удалось скопировать карточку контакта. Попробуйте ещё раз.') :
            t('Не удалось скопировать. Выделите значение и нажмите Ctrl+C.')}
        </p>}
        {inspectContactCard && <>
          <Button type="button" onClick={event => {
            inspectButton.current = event.currentTarget;
            setInspectingContactCard(true);
          }}>
            {t('Проверить карточку контакта')}
          </Button>
          {inspectingContactCard && <FriendsContactCardDialog inspect={inspectContactCard} onClose={() => {
            restoreInspectFocus.current = true;
            setInspectingContactCard(false);
          }}/>}
        </>}
        {notifications && history && <>
          <Button type="button" className="friends-global-notifications" aria-haspopup="dialog"
            aria-disabled={conversationOperation !== 'idle' || undefined} onClick={event => {
              if (conversationOperation !== 'idle') return;
              notificationsTrigger.current = event.currentTarget;
              setNotificationsOpen(true);
            }}>{t('Личные уведомления')}</Button>
          {notificationsOpen && <FriendsNotificationDialog peerId={null}
            get={peerId => runConversationOperation(() => notifications.get(peerId))}
            set={(...args) => runConversationOperation(() => notifications.set(...args))}
            onClear={history.onClear} onPrivacyDismiss={dismissNotifications} onClose={() => {
              restoreNotificationsFocus.current = true;
              setNotificationsOpen(false);
            }}/>}
        </>}
      </>}
    </div>
    {state.status === 'ready' && waitForConversation && <p role="status">{t('Загружаем список…')}</p>}
    {state.status === 'ready' && !waitForConversation && directory && (page === 'requests' || page === 'friends' && !history) && <FriendsDirectory
      key={state.profileId + ':' + page} kind={page}
      list={page === 'friends' ? directory.contacts : directory.requests} onClear={directory.onClear}
      onChanged={page === 'friends' ? directory.onChanged : undefined}/>}
    {state.status === 'ready' && !waitForConversation && page === 'friends' && (history
      ? <FriendsConversations key={state.profileId} {...history} markRead={persistReadMark ? markRead : undefined}
        setFavorite={persistFavorite ? setFavorite : undefined} setHidden={persistHidden ? setHidden : undefined}
        search={searchHistory ? search : undefined}
        runConversationOperation={runConversationOperation}
        contacts={directory && { list: directory.contacts, onClear: directory.onClear, onChanged: directory.onChanged }}/>
      : <p role="status">{t('Локальная история недоступна.')}</p>)}
  </section>;
}
