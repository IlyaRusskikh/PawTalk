import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { t, useLanguage } from './i18n';
import { Button } from './ui/Button';

type Desktop = NonNullable<Window['desktop']>;
type Listing = Awaited<ReturnType<NonNullable<Desktop['listTemporaryFriendsOwnDeviceSync']>>>;
type Peer = Extract<Listing, { status: 'ready' }>['devices'][number];
type Contacts = Awaited<ReturnType<NonNullable<Desktop['listTemporaryFriendsRelationships']>>>;
type Contact = Extract<Contacts, { status: 'ready' }>['contacts'][number];
type Action = 'approve' | 'revoke';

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

function foreground() {
  return !document.hidden && document.hasFocus();
}

export function TemporaryRelayOwnDeviceSync({ serverId, name }: { serverId: string; name: string }) {
  const { listTemporaryFriendsOwnDeviceSync: list, changeTemporaryFriendsOwnDeviceSync: change,
    listTemporaryFriendsRelationships: listContacts, approveTemporaryFriendsRelationship: approveContact,
    onFriendsHistoryCleared: onClear } = window.desktop ?? {};
  useLanguage();
  const [listing, setListing] = useState<Listing>();
  const [contacts, setContacts] = useState<Contacts>();
  const [relationshipNotice, setRelationshipNotice] = useState<keyof typeof relationshipMessages>();
  const [message, setMessage] = useState<{ status: keyof typeof actionMessages; peerDeviceId: string }>();
  const [busy, setBusy] = useState(false);
  const active = useRef({ mounted: false, opened: false, pending: false, refresh: false, epoch: 0 });

  const readDevices = useCallback(async (current: () => boolean) => {
    if (!list) return;
    const reply = await list(serverId).catch(() => ({ status: 'unavailable' as const }));
    if (!current()) return;
    if (reply.status === 'locked') active.current.opened = false;
    setListing(reply);
  }, [list, serverId]);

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
      if (ui.mounted && ui.opened && ui.refresh && foreground()) {
        ui.refresh = false;
        void run(readDevices);
      }
    }
  }, [readDevices]);

  useLayoutEffect(() => {
    const ui = { mounted: true, opened: false, pending: false, refresh: false, epoch: 0 };
    active.current = ui;
    function clear() {
      ui.epoch++;
      ui.refresh = false;
      setListing(undefined);
      setMessage(undefined);
      setContacts(undefined);
      setRelationshipNotice(undefined);
    }
    function focus() {
      if (!ui.opened || !foreground()) return;
      if (ui.pending) ui.refresh = true;
      else void perform(readDevices);
    }
    function visibility() { if (document.hidden) clear(); else focus(); }
    const unsubscribe = onClear?.(() => { ui.opened = false; clear(); });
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
  }, [onClear, perform, readDevices]);

  const waiting = listing?.status === 'ready' && listing.devices.some(peer => peer.status === 'waiting');
  useEffect(() => {
    if (!waiting) return;
    const timer = window.setInterval(() => { void perform(readDevices); }, 3_000);
    return () => window.clearInterval(timer);
  }, [perform, readDevices, waiting]);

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

  const peers = listing?.status === 'ready' ? listing.devices : [];
  const announce = message && !peers.some(peer => peer.deviceId === message.peerDeviceId &&
    (peer.status === message.status || (message.status === 'waiting' && peer.status === 'approved')));
  return <fieldset className="form-fields" aria-busy={busy}>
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
    {!!peers.length && <ul className="form-fields">{peers.map(peer => {
      const label = peer.name && peers.filter(other => other.name === peer.name).length === 1
        ? peer.name : `${peer.name || t('Устройство')} (${peer.deviceId.slice(-8)})`;
      return <li key={peer.deviceId}>
        <p><bdi>{label}</bdi></p>
        <p role="status">{t(deviceStatuses[peer.status])}</p>
        <div className="modal-actions">
          {peer.status === 'off' ? <Button type="button" disabled={busy}
            aria-label={t('Разрешить синхронизацию с устройством {0}', label)} onClick={() => changeAccess(peer, 'approve')}>
            {t('Разрешить синхронизацию')}
          </Button> : <Button type="button" variant="danger" disabled={busy}
            aria-label={t('Отозвать доступ к синхронизации для устройства {0}', label)} onClick={() => changeAccess(peer, 'revoke')}>
            {peer.status === 'closing' ? t('Повторить отзыв доступа') : t('Отозвать доступ к синхронизации')}
          </Button>}
        </div>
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
  </fieldset>;
}
