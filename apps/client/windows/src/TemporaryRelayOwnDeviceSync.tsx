import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { t, useLanguage } from './i18n';
import { Button } from './ui/Button';

type Desktop = NonNullable<Window['desktop']>;
type Listing = Awaited<ReturnType<NonNullable<Desktop['listTemporaryFriendsOwnDeviceSync']>>>;
type Peer = Extract<Listing, { status: 'ready' }>['devices'][number];
type Contacts = Awaited<ReturnType<NonNullable<Desktop['listTemporaryFriendsRelationships']>>>;
type Contact = Extract<Contacts, { status: 'ready' }>['contacts'][number];
type Renewals = Awaited<ReturnType<NonNullable<Desktop['listTemporaryFriendsDeliveryRenewals']>>>;
type Renewal = Extract<Renewals, { status: 'ready' }>['routes'][number];
type Friends = Awaited<ReturnType<NonNullable<Desktop['listFriendsContacts']>>>;
type Friend = Extract<Friends, { status: 'ready' }>['rows'][number];
type Action = 'approve' | 'approve-friendship' | 'approve-text-history' | 'approve-thumbnail' | 'approve-poll' | 'approve-checklist' | 'revoke';
type TransferCategory = 'text-history' | 'thumbnail' | 'poll' | 'checklist';
const maxTransferPages = 16;

const deviceStatuses = {
  off: 'Подключение не разрешено.',
  waiting: 'Ожидает подтверждения на втором устройстве.',
  approved: 'Подключение для синхронизации одобрено.',
  closing: 'Доступ закрыт на этом устройстве. Relay ещё не подтвердил отзыв.',
} as const;

const actionMessages = {
  waiting: deviceStatuses.waiting,
  approved: deviceStatuses.approved,
  closing: deviceStatuses.closing,
  closed: 'Доступ для синхронизации отозван.',
  unavailable: 'Не удалось изменить доступ для синхронизации. Обновите список устройств.',
  locked: 'Разблокируйте «Друзей», чтобы управлять синхронизацией.',
  cancelled: 'Действие отменено.',
} as const;

const relationshipMessages = {
  waiting: 'Ожидается подтверждение контакта в этой комнате.',
  installed: 'Контакт подтверждён на этом устройстве.',
  unavailable: 'Подтверждение контакта сейчас недоступно.',
  cancelled: 'Действие отменено.',
} as const;

const renewalMessages = {
  waiting: 'На втором устройстве тоже потребуется подтверждение.',
  committed: 'Доставка новых сообщений восстановлена.',
  unavailable: 'Для этого устройства восстановление доставки сейчас недоступно.',
  cancelled: 'Действие отменено.',
} as const;

function roomUI(mounted: boolean) {
  return { mounted, opened: false, renewalsOpened: false, pending: false, refresh: false, epoch: 0,
    renewalOutcome: undefined as keyof typeof renewalMessages | undefined,
    transferProgress: undefined as { pendingEvents: number; hasMore: boolean } | undefined,
    transferOutcome: undefined as 'queued' | 'capacity-exceeded' | 'delivery-unconfirmed' | 'renew-required' | 'update-required' | 'scanning' | 'complete' | 'unavailable' | 'locked' | 'cancelled' | undefined };
}

function foreground() {
  return !document.hidden && document.hasFocus();
}

export function TemporaryRelayOwnDeviceSync({ serverId, name }: { serverId: string; name: string }) {
  const { listTemporaryFriendsOwnDeviceSync: list, changeTemporaryFriendsOwnDeviceSync: change,
    queueTemporaryFriendsOwnDeviceTextTransfer: queueText,
    queueTemporaryFriendsOwnDeviceThumbnailTransfer: queueThumbnail,
    queueTemporaryFriendsOwnDeviceInteractiveTransfer: queueInteractive,
    checkTemporaryFriendsOwnDeviceThumbnailSource: checkThumbnailSource,
    readFriendsHistory: readHistory, listFriendsContacts: listFriends,
    listTemporaryFriendsRelationships: listContacts, approveTemporaryFriendsRelationship: approveContact,
    listTemporaryFriendsDeliveryRenewals: listRenewals, renewTemporaryFriendsDelivery: renewDelivery,
    onFriendsHistoryCleared: onClear } = window.desktop ?? {};
  useLanguage();
  const [listing, setListing] = useState<Listing>();
  const [contacts, setContacts] = useState<Contacts>();
  const [relationshipNotice, setRelationshipNotice] = useState<keyof typeof relationshipMessages>();
  const [renewals, setRenewals] = useState<Renewals>();
  const [renewalNotice, setRenewalNotice] = useState<keyof typeof renewalMessages>();
  const [message, setMessage] = useState<{ status: keyof typeof actionMessages; peerDeviceId: string }>();
  const [friends, setFriends] = useState<Friends>();
  const [transferPages, setTransferPages] = useState(0);
  const [transferPageError, setTransferPageError] = useState(false);
  const [transferDeviceId, setTransferDeviceId] = useState<string>();
  const [transferCategory, setTransferCategory] = useState<TransferCategory>('text-history');
  const [previewFriendId, setPreviewFriendId] = useState<string>();
  const [previewRows, setPreviewRows] = useState<Extract<Awaited<ReturnType<NonNullable<Desktop['readFriendsHistory']>>>, { status: 'ready' }>['items']>();
  const [previewCursor, setPreviewCursor] = useState<string | null>(null);
  const [previewUnavailable, setPreviewUnavailable] = useState(false);
  const [transferNotice, setTransferNotice] = useState<'queued' | 'capacity-exceeded' | 'delivery-unconfirmed' | 'renew-required' | 'update-required' | 'scanning' | 'complete' | 'unavailable' | 'locked' | 'cancelled'>();
  const [transferProgress, setTransferProgress] = useState<{ pendingEvents: number; hasMore: boolean }>();
  const [busy, setBusy] = useState(false);
  const active = useRef(roomUI(false));

  const readDevices = useCallback(async (current: () => boolean) => {
    if (!list) return;
    const reply = await list(serverId).catch(() => ({ status: 'unavailable' as const }));
    if (!current()) return;
    if (reply.status === 'locked') active.current.opened = false;
    setListing(reply);
  }, [list, serverId]);

  const readRenewals = useCallback(async (current: () => boolean) => {
    if (!listRenewals) return;
    const reply = await listRenewals(serverId).catch(() => ({ status: 'unavailable' as const }));
    if (!current()) return;
    setRenewals(reply);
    if (reply.status === 'ready' && !reply.routes.some(route => route.pending)) {
      setRenewalNotice(previous => previous === 'waiting' ? undefined : previous);
    }
    return reply;
  }, [listRenewals, serverId]);

  const readVisible = useCallback(async (current: () => boolean) => {
    const ui = active.current;
    if (ui.opened) await readDevices(current);
    if (!current()) return;
    if (ui.transferOutcome) {
      setTransferNotice(ui.transferOutcome);
      setTransferProgress(ui.transferProgress);
      ui.transferOutcome = undefined;
      ui.transferProgress = undefined;
    }
    if (!ui.renewalsOpened && !ui.renewalOutcome) return;
    const reply = await readRenewals(current);
    if (current() && reply?.status === 'ready') {
      ui.renewalsOpened = true;
      if (ui.renewalOutcome) setRenewalNotice(ui.renewalOutcome);
    }
    if (current()) ui.renewalOutcome = undefined;
  }, [readDevices, readRenewals]);

  const perform = useCallback(async function run(work: (current: () => boolean) => Promise<void>) {
    const ui = active.current;
    if (!ui.mounted || ui.pending || !foreground()) return;
    const epoch = ui.epoch;
    ui.pending = true;
    setBusy(true);
    try { await work(() => ui.mounted && ui.epoch === epoch && foreground()); }
    finally {
      ui.pending = false;
      if (ui.mounted) setBusy(false);
      if (ui.mounted && (ui.opened || ui.renewalsOpened || ui.renewalOutcome) && ui.refresh && foreground()) {
        ui.refresh = false;
        void run(readVisible);
      }
    }
  }, [readVisible]);

  useLayoutEffect(() => {
    const ui = roomUI(true);
    active.current = ui;
    function clear() {
      ui.epoch++;
      ui.refresh = false;
      ui.renewalOutcome = undefined;
      setListing(undefined);
      setMessage(undefined);
      setFriends(undefined);
      setTransferPages(0);
      setTransferPageError(false);
      setTransferDeviceId(undefined);
      setPreviewFriendId(undefined);
      setPreviewRows(undefined);
      setPreviewCursor(null);
      setPreviewUnavailable(false);
      setTransferNotice(undefined);
      setContacts(undefined);
      setRelationshipNotice(undefined);
      setRenewals(undefined);
      setRenewalNotice(undefined);
    }
    function focus() {
      if ((!ui.opened && !ui.renewalsOpened && !ui.renewalOutcome && !ui.transferOutcome) || !foreground()) return;
      if (ui.pending) ui.refresh = true;
      else void perform(readVisible);
    }
    function visibility() { if (document.hidden) clear(); else focus(); }
    const unsubscribe = onClear?.(() => { ui.opened = ui.renewalsOpened = false; clear(); });
    window.addEventListener('blur', clear);
    window.addEventListener('focus', focus);
    document.addEventListener('visibilitychange', visibility);
    clear();
    setBusy(false);
    return () => {
      ui.mounted = false;
      unsubscribe?.();
      window.removeEventListener('blur', clear);
      window.removeEventListener('focus', focus);
      document.removeEventListener('visibilitychange', visibility);
    };
  }, [onClear, perform, readVisible]);

  const waiting = (listing?.status === 'ready' && listing.devices.some(peer => peer.status === 'waiting')) ||
    (renewals?.status === 'ready' && renewals.routes.some(route => route.pending));
  useEffect(() => {
    if (!waiting) return;
    const timer = window.setInterval(() => { void perform(readVisible); }, 3_000);
    return () => window.clearInterval(timer);
  }, [perform, readVisible, waiting]);

  if (!list || !change || !onClear) return null;

  function showDevices() {
    if (!foreground()) return;
    active.current.opened = true;
    setMessage(undefined);
    void perform(readDevices);
  }

  function changeAccess(peer: Peer, action: Action) {
    if (!change || listing?.status !== 'ready' || !listing.devices.includes(peer)) return;
    void perform(async current => {
      setMessage(undefined);
      const { status } = await change(serverId, peer.deviceId, action).catch(() => ({ status: 'unavailable' as const }));
      if (!current()) return;
      setMessage({ status, peerDeviceId: peer.deviceId });
      if (status === 'locked' || status === 'unavailable') {
        if (status === 'locked') active.current.opened = false;
        setListing({ status });
        return;
      }
      if (status !== 'cancelled') await readDevices(current);
    });
  }

  function showTransfer(peer: Peer, category: TransferCategory) {
    if (!listFriends || peer.status !== 'approved' || peer.category !== category) return;
    void perform(async current => {
      const reply = await listFriends(null).catch(() => ({ status: 'unavailable' as const }));
      if (!current()) return;
      setTransferDeviceId(peer.deviceId);
      setTransferCategory(category);
      setPreviewFriendId(undefined);
      setPreviewRows(undefined);
      setPreviewCursor(null);
      setPreviewUnavailable(false);
      setFriends(reply);
      setTransferPages(reply.status === 'ready' ? 1 : 0);
      setTransferPageError(false);
      setTransferNotice(undefined);
    });
  }

  function showMoreTransferFriends(peer: Peer) {
    if (!listFriends || peer.deviceId !== transferDeviceId || friends?.status !== 'ready' ||
        !friends.nextCursor) return;
    const cursor = friends.nextCursor;
    void perform(async current => {
      const reply = await listFriends(cursor).catch(() => ({ status: 'unavailable' as const }));
      if (!current()) return;
      if (reply.status !== 'ready' || reply.nextCursor === cursor) {
        setTransferPageError(true);
        return;
      }
      const rotate = transferPages >= maxTransferPages;
      const seen = new Set(rotate ? [] : friends.rows.map(row => row.peerId));
      const rows = [...(rotate ? [] : friends.rows), ...reply.rows.filter(row => {
        if (seen.has(row.peerId)) return false;
        seen.add(row.peerId);
        return true;
      })];
      setFriends({ status: 'ready', rows, nextCursor: reply.nextCursor });
      setTransferPages(rotate ? 1 : transferPages + 1);
      if (rotate) {
        setPreviewFriendId(undefined);
        setPreviewRows(undefined);
        setPreviewCursor(null);
      }
      setTransferPageError(false);
    });
  }

  function showPreviews(peer: Peer, friend: Friend, cursor: string | null = null) {
    if (!readHistory || !checkThumbnailSource || peer.deviceId !== transferDeviceId ||
        friends?.status !== 'ready' || !friends.rows.includes(friend) ||
        cursor !== null && (previewFriendId !== friend.peerId || cursor !== previewCursor)) return;
    void perform(async current => {
      const reply = await readHistory(friend.peerId, cursor).catch(() => ({ status: 'unavailable' as const }));
      if (!current()) return;
      const eligible: NonNullable<typeof previewRows> = [];
      let unavailable = reply.status !== 'ready';
      if (reply.status === 'ready') {
        for (const item of reply.items) {
          if (item.direction === 'outgoing' || item.attachmentThumbnailAvailable !== true) continue;
          const source = await checkThumbnailSource(serverId, peer.deviceId, friend.peerId, item.messageId)
            .catch(() => ({ status: 'unavailable' as const }));
          if (!current()) return;
          if (source.status === 'ready') eligible.push(item);
          if (source.status === 'locked' || source.status === 'unavailable') unavailable = true;
        }
      }
      setPreviewFriendId(friend.peerId);
      setPreviewRows(previous => cursor === null ? eligible : [...(previous ?? []), ...eligible]);
      setPreviewCursor(reply.status === 'ready' ? reply.nextCursor : null);
      setPreviewUnavailable(unavailable);
    });
  }

  function queuePreviewTransfer(peer: Peer, friend: Friend, role: 'sender' | 'recipient', messageId: string | null) {
    if (!queueThumbnail || peer.deviceId !== transferDeviceId || friends?.status !== 'ready' ||
        !friends.rows.includes(friend) || (role === 'sender' &&
          (previewFriendId !== friend.peerId || !previewRows?.some(row => row.messageId === messageId)))) return;
    void perform(async current => {
      const ui = active.current;
      const result = await queueThumbnail(serverId, peer.deviceId, friend.peerId, role, messageId)
        .catch(() => ({ status: 'unavailable' as const }));
      if (!ui.mounted || active.current !== ui) return;
      ui.transferOutcome = result.status;
      ui.transferProgress = undefined;
      ui.refresh = true;
      if (current()) { setTransferNotice(result.status); setTransferProgress(ui.transferProgress);
        ui.transferOutcome = undefined; ui.transferProgress = undefined; }
    });
  }

  function queueTextTransfer(peer: Peer, friend: Friend, role: 'sender' | 'recipient') {
    if (!queueText || peer.deviceId !== transferDeviceId || friends?.status !== 'ready' ||
        !friends.rows.includes(friend)) return;
    void perform(async current => {
      const ui = active.current;
      const result = await queueText(serverId, peer.deviceId, friend.peerId, role)
        .catch(() => ({ status: 'unavailable' as const }));
      if (!ui.mounted || active.current !== ui) return;
      ui.transferOutcome = result.status;
      ui.transferProgress = undefined;
      ui.refresh = true;
      if (current()) {
        setTransferNotice(result.status);
        setTransferProgress(undefined);
        ui.transferOutcome = undefined;
      }
    });
  }

  function queueInteractiveTransfer(peer: Peer, friend: Friend, role: 'sender' | 'recipient') {
    if (!queueInteractive || !['poll', 'checklist'].includes(transferCategory) ||
        peer.category !== transferCategory || peer.deviceId !== transferDeviceId ||
        friends?.status !== 'ready' || !friends.rows.includes(friend)) return;
    void perform(async current => {
      const ui = active.current;
      const result = await queueInteractive(serverId, peer.deviceId, friend.peerId, role,
        transferCategory as 'poll' | 'checklist').catch(() => ({ status: 'unavailable' as const }));
      if (!ui.mounted || active.current !== ui) return;
      ui.transferOutcome = result.status;
      ui.transferProgress = 'pendingEvents' in result && typeof result.pendingEvents === 'number' &&
        (result.pendingEvents > 0 || result.hasMore === true)
        ? { pendingEvents: result.pendingEvents, hasMore: result.hasMore === true } : undefined;
      ui.refresh = true;
      if (current()) { setTransferNotice(result.status); setTransferProgress(ui.transferProgress);
        ui.transferOutcome = undefined; ui.transferProgress = undefined; }
    });
  }

  function showContacts() {
    if (!listContacts) return;
    void perform(async current => {
      const reply = await listContacts(serverId).catch(() => ({ status: 'unavailable' as const }));
      if (current()) { setContacts(reply); setRelationshipNotice(undefined); }
    });
  }

  function confirmContact(contact: Contact) {
    if (!approveContact || contacts?.status !== 'ready' || !contacts.contacts.includes(contact)) return;
    void perform(async current => {
      const { status } = await approveContact(serverId, contact.sourceDeviceId, contact.peerId)
        .catch(() => ({ status: 'unavailable' as const }));
      if (!current()) return;
      setRelationshipNotice(status);
      if (status === 'installed') setContacts({ status: 'ready', contacts: contacts.contacts.filter(row => row.peerId !== contact.peerId) });
    });
  }

  function confirmRenewal(route: Renewal) {
    if (!renewDelivery || renewals?.status !== 'ready' || !renewals.routes.includes(route)) return;
    void perform(async () => {
      const ui = active.current;
      const { status } = await renewDelivery(serverId, route.peerId, route.peerDeviceId)
        .catch(() => ({ status: 'unavailable' as const }));
      if (!ui.mounted || active.current !== ui) return;
      // The native dialog can clear the protected list on blur. Reopen it only
      // after a fresh foreground read for this room, never from the action's old rows.
      ui.renewalOutcome = status;
      ui.refresh = true;
    });
  }

  const peers = listing?.status === 'ready' ? listing.devices : [];
  const announce = message && !peers.some(peer => peer.deviceId === message.peerDeviceId &&
    (peer.status === message.status || (message.status === 'waiting' && peer.status === 'approved')));
  return <><fieldset className="form-fields" aria-busy={busy}>
    <legend>{t('Синхронизация своих устройств в комнате «{0}»', name)}</legend>
    <div className="modal-actions">
      <Button type="button" disabled={busy} onClick={showDevices}>
        {listing ? t('Обновить список устройств') : t('Показать устройства для синхронизации')}
      </Button>
    </div>
    {listing?.status === 'ready' && !peers.length && <p role="status">{t('Нет других устройств для синхронизации в этой комнате.')}</p>}
    {listing?.status === 'unavailable' && !message && <p role="status">{t('Синхронизация устройств пока недоступна для этой комнаты.')}</p>}
    {listing?.status === 'locked' && !message && <p role="status">{t(actionMessages.locked)}</p>}
    {announce && <p role="status">{t(actionMessages[message.status])}</p>}
    {transferNotice && <p role="status">{t(transferNotice === 'queued'
      ? transferProgress ? 'Партия исходных событий поставлена в очередь. После подтверждения можно продолжить перенос.'
        : 'Перенос этого диалога поставлен в очередь.' : transferNotice === 'cancelled'
        ? 'Действие отменено.' : transferNotice === 'capacity-exceeded'
          ? 'Очередь передачи заполнена. Исходные события сохранены; повторите после освобождения места.'
          : transferNotice === 'delivery-unconfirmed'
            ? 'Доставка предыдущей партии не подтверждена. Новое согласие не повторяет её автоматически.'
            : transferNotice === 'renew-required'
              ? 'Партия завершена. Обновите согласие обоих устройств для продолжения переноса.'
              : transferNotice === 'update-required'
                ? 'Старые исходные события требуют отдельного восстановления после обновления. Перенос остановлен без пропуска данных.'
              : transferNotice === 'scanning'
                ? 'Просмотр сохранённых событий продолжается. Нажмите перенос ещё раз.'
                : transferNotice === 'complete'
                  ? 'Все найденные исходные события поставлены в очередь или уже подтверждены.'
          : 'Не удалось поставить перенос в очередь. Обновите список.')}{transferNotice === 'queued' && transferProgress &&
            t(' Событий в партии: {0}.', transferProgress.pendingEvents)}{transferNotice === 'renew-required' && transferProgress?.hasMore &&
            t(' Остались события для следующей партии.')}</p>}
    {!!peers.length && <ul className="form-fields">{peers.map(peer => {
      const label = peer.name && peers.filter(other => other.name === peer.name).length === 1
        ? peer.name : `${peer.name || t('Устройство')} (${peer.deviceId.slice(-8)})`;
      return <li key={peer.deviceId}>
        <p><bdi>{label}</bdi></p>
        <p role="status">{t(deviceStatuses[peer.status])} {peer.category && t(peer.category === 'nickname'
          ? 'Категория: псевдоним.' : peer.category === 'friendship' ? 'Категория: дружба и блокировки.'
            : peer.category === 'text-history' ? 'Категория: текстовая история.'
              : peer.category === 'thumbnail' ? 'Категория: миниатюры.'
                : peer.category === 'poll' ? 'Категория: события опросов.'
                  : peer.category === 'checklist' ? 'Категория: события чек-листов.' : 'Категория: отдельные данные.')}</p>
        <div className="modal-actions">
          {peer.status !== 'closing' && peer.status !== 'waiting' && <>
            {peer.category !== 'nickname' && <Button type="button" disabled={busy}
              onClick={() => changeAccess(peer, 'approve')}>{t('Разрешить перенос псевдонима')}</Button>}
            {peer.category !== 'friendship' && <Button type="button" disabled={busy}
              onClick={() => changeAccess(peer, 'approve-friendship')}>{t('Разрешить перенос дружбы')}</Button>}
            {peer.category !== 'text-history' && <Button type="button" disabled={busy}
              onClick={() => changeAccess(peer, 'approve-text-history')}>{t('Разрешить перенос текстовой истории')}</Button>}
            {peer.category !== 'thumbnail' && <Button type="button" disabled={busy}
              onClick={() => changeAccess(peer, 'approve-thumbnail')}>{t('Разрешить перенос миниатюр')}</Button>}
            {peer.category !== 'poll' && <Button type="button" disabled={busy}
              onClick={() => changeAccess(peer, 'approve-poll')}>{t('Разрешить перенос событий опросов')}</Button>}
            {peer.category !== 'checklist' && <Button type="button" disabled={busy}
              onClick={() => changeAccess(peer, 'approve-checklist')}>{t('Разрешить перенос событий чек-листов')}</Button>}
          </>}
          {peer.status !== 'off' && <Button type="button" variant="danger" disabled={busy}
            aria-label={t('Отозвать доступ к синхронизации для устройства {0}', label)} onClick={() => changeAccess(peer, 'revoke')}>
            {peer.status === 'closing' ? t('Повторить отзыв доступа') : t('Отозвать доступ к синхронизации')}
          </Button>}
          {peer.status === 'approved' && peer.category === 'text-history' && queueText && listFriends &&
            <Button type="button" disabled={busy} onClick={() => showTransfer(peer, 'text-history')}>
              {t('Выбрать диалог для переноса текста')}
            </Button>}
          {peer.status === 'approved' && peer.category === 'thumbnail' && queueThumbnail && listFriends &&
            <Button type="button" disabled={busy} onClick={() => showTransfer(peer, 'thumbnail')}>
              {t('Выбрать диалог для переноса миниатюры')}
            </Button>}
          {peer.status === 'approved' && (peer.category === 'poll' || peer.category === 'checklist') && queueInteractive && listFriends &&
            <Button type="button" disabled={busy} onClick={() => showTransfer(peer, peer.category as 'poll' | 'checklist')}>
              {t('Выбрать диалог для переноса оригинальных событий')}
            </Button>}
        </div>
        {transferDeviceId === peer.deviceId && <div className="form-fields">
          {friends?.status === 'ready' && (!friends.rows.length ? <p role="status">{t('Нет доступных диалогов.')}</p>
            : <ul className="form-fields">{friends.rows.map(friend => <li key={friend.peerId}>
              <p><bdi>{'alias' in friend && friend.alias || `${friend.peerId.slice(0, 8)}…${friend.peerId.slice(-8)}`}</bdi></p>
              {transferCategory === 'text-history' ? <div className="modal-actions">
                <Button type="button" disabled={busy} onClick={() => queueTextTransfer(peer, friend, 'sender')}>
                  {t('Передать текст этого диалога')}</Button>
                <Button type="button" disabled={busy} onClick={() => queueTextTransfer(peer, friend, 'recipient')}>
                  {t('Принять текст этого диалога')}</Button>
              </div> : transferCategory === 'poll' || transferCategory === 'checklist' ? <div className="form-fields">
                <p>{t('Переносятся только исходные события устройства-автора при действующем согласии. Сохранённые исходные события можно перенести после включения синхронизации; события без исходной авторской записи остаются нерешёнными.')}</p>
                <div className="modal-actions">
                  <Button type="button" disabled={busy} onClick={() => queueInteractiveTransfer(peer, friend, 'sender')}>
                    {t('Передавать оригинальные события этого диалога')}</Button>
                  <Button type="button" disabled={busy} onClick={() => queueInteractiveTransfer(peer, friend, 'recipient')}>
                    {t('Принимать оригинальные события этого диалога')}</Button>
                </div>
              </div> : <div className="form-fields">
                <div className="modal-actions">
                  <Button type="button" disabled={busy} onClick={() => showPreviews(peer, friend)}>
                    {t('Показать доступные миниатюры')}</Button>
                  <Button type="button" disabled={busy} onClick={() => queuePreviewTransfer(peer, friend, 'recipient', null)}>
                    {t('Принять одну миниатюру, выбранную на другом устройстве')}</Button>
                </div>
                <p>{t('Другое устройство выберет одну миниатюру из этого диалога. Оригинал файла не переносится.')}</p>
                {previewFriendId === friend.peerId && (!previewRows?.length
                  ? <p role="status">{t('Среди загруженных сообщений нет миниатюр, полученных этим устройством.')}</p>
                  : <ul className="form-fields">{previewRows.map(row => <li key={row.messageId}>
                    <p><bdi>{row.attachment?.name || row.messageId.slice(0, 12)}</bdi></p>
                    <p><code>{row.messageId}</code></p>
                    <Button type="button" disabled={busy} onClick={() => queuePreviewTransfer(peer, friend, 'sender', row.messageId)}>
                      {t('Передать эту миниатюру')}</Button>
                  </li>)}</ul>)}
                {previewFriendId === friend.peerId && previewUnavailable &&
                  <p role="status">{t('Часть миниатюр сейчас недоступна. Обновите список.')}</p>}
                {previewFriendId === friend.peerId && previewCursor && <Button type="button" disabled={busy}
                  onClick={() => showPreviews(peer, friend, previewCursor)}>{t('Показать более ранние сообщения')}</Button>}
              </div>}
            </li>)}</ul>)}
          {friends?.status === 'ready' && friends.nextCursor &&
            <Button type="button" disabled={busy} onClick={() => showMoreTransferFriends(peer)}>
              {t('Показать ещё диалоги')}</Button>}
          {transferPageError && <p role="status">{t('Не удалось загрузить следующую страницу диалогов. Повторите попытку.')}</p>}
          {friends && friends.status !== 'ready' && <p role="status">{t('Список диалогов сейчас недоступен.')}</p>}
        </div>}
      </li>;
    })}</ul>}
    {listContacts && approveContact && <>
      <div className="modal-actions">
        <Button type="button" disabled={busy} onClick={showContacts}>{t('Найти друзей с другого устройства')}</Button>
      </div>
      {relationshipNotice && <p role="status">{t(relationshipMessages[relationshipNotice])}</p>}
      {contacts?.status === 'unavailable' && <p role="status">{t('Проверка друзей сейчас недоступна.')}</p>}
      {contacts?.status === 'ready' && (!contacts.contacts.length ? <p role="status">{t('Нет друзей, ожидающих подтверждения.')}</p>
        : <ul className="form-fields">{contacts.contacts.map(contact => {
          const label = `${contact.peerId.slice(0, 8)}…${contact.peerId.slice(-8)}`;
          return <li key={`${contact.peerId}.${contact.sourceDeviceId}`}>
            <Button type="button" disabled={busy} onClick={() => confirmContact(contact)}>{t('Подтвердить друга {0}', label)}</Button>
          </li>;
        })}</ul>)}
    </>}
  </fieldset>
    {listRenewals && renewDelivery && <fieldset className="form-fields" aria-busy={busy}>
      <legend>{t('Восстановление доставки личных сообщений')}</legend>
      <div className="modal-actions">
        <Button type="button" disabled={busy} onClick={() => {
          setRenewalNotice(undefined);
          active.current.renewalsOpened = true;
          void perform(async current => { await readRenewals(current); });
        }}>{t('Проверить подключения в комнате')}</Button>
      </div>
      {renewalNotice && renewalNotice !== 'waiting' && <p role="status">{t(renewalMessages[renewalNotice])}</p>}
      {renewals?.status === 'unavailable' && !renewalNotice && <p role="status">{t(renewalMessages.unavailable)}</p>}
      {renewals?.status === 'ready' && (!renewals.routes.length
        ? <p role="status">{t('Нет сохранённых подключений для восстановления.')}</p>
        : <ul className="form-fields">{renewals.routes.map(route => {
          const label = `${route.peerId.slice(0, 8)}…${route.peerId.slice(-8)} · ${route.peerDeviceId.slice(-8)}`;
          return <li key={`${route.peerId}.${route.peerDeviceId}`}>
            <p><bdi>{label}</bdi></p>
            {route.pending && <p role="status">{t(renewalMessages.waiting)}</p>}
            <div className="modal-actions">
              <Button type="button" disabled={busy} onClick={() => confirmRenewal(route)}
                aria-label={t('Проверить доставку для устройства {0}', label)}>{t('Проверить доставку')}</Button>
            </div>
          </li>;
        })}</ul>)}
    </fieldset>}
  </>;
}
