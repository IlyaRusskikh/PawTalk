import { useLayoutEffect, useRef, useState } from 'react';
import { Modal } from './Modal';
import { Button } from './ui/Button';
import { t, useLanguage } from './i18n';

export type FriendsDeviceRosterAccess = {
  list(profileId: string): Promise<FriendsDeviceRosterResult>;
  revoke?(profileId: string, deviceId: string, rosterHead: string): Promise<FriendsDeviceRevocationResult>;
  publish?(profileId: string, rosterHead: string): Promise<FriendsRosterPublicationResult>;
  refreshRoster?(profileId: string): Promise<FriendsRosterRefreshResult>;
  onClear(callback: () => void): () => void;
};

export function FriendsDeviceRoster({ profileId, list, revoke, publish, refreshRoster, onClear }: FriendsDeviceRosterAccess & { profileId: string }) {
  const [open, setOpen] = useState(false);
  const [roster, setRoster] = useState<FriendsDeviceRosterResult>();
  const [refresh, setRefresh] = useState(0);
  const [pending, setPending] = useState(false);
  const [notice, setNotice] = useState<'revoked' | 'unavailable'>();
  const [publishing, setPublishing] = useState(false);
  const [publication, setPublication] = useState<FriendsRosterPublicationResult>();
  const [checking, setChecking] = useState(false);
  const [checkResult, setCheckResult] = useState<FriendsRosterRefreshResult>();
  const session = useRef<object | null>(null);
  const revocation = useRef<object | null>(null);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const restoreFocus = useRef(false);
  const language = useLanguage();

  useLayoutEffect(() => {
    if (!open && restoreFocus.current) {
      restoreFocus.current = false;
      if (document.hasFocus()) trigger.current?.focus();
    }
  }, [open]);

  useLayoutEffect(() => {
    if (!open) return;
    const scope = {};
    session.current = scope;
    let active = true;
    let timer: number | undefined;
    function clear() {
      active = false;
      session.current = null;
      setRoster(undefined);
      setOpen(false);
    }
    function foregroundLost() {
      // The native confirmation blurs this window. Hide data while it is open,
      // then require both a current IPC result and a focused renderer.
      if (revocation.current !== scope) clear();
    }
    function visibilityChanged() {
      if (document.hidden) clear();
    }
    function checkExpiry(expiresAtMs: number) {
      if (!active) return;
      const remaining = expiresAtMs - Date.now();
      if (remaining <= 0) setRoster({ status: 'roster-expired' });
      else timer = window.setTimeout(() => checkExpiry(expiresAtMs), Math.min(remaining, 86_400_000));
    }
    const unsubscribe = onClear(foregroundLost);
    window.addEventListener('blur', foregroundLost);
    document.addEventListener('visibilitychange', visibilityChanged);
    void (async () => {
      try {
        const result = await list(profileId);
        if (!active || document.hidden || !document.hasFocus()) return;
        if (result.status === 'locked') { clear(); return; }
        setRoster(result);
        if (result.status === 'ready') checkExpiry(result.expiresAtMs);
      } catch {
        if (active && !document.hidden && document.hasFocus()) setRoster({ status: 'unavailable' });
      }
    })();
    return () => {
      active = false;
      if (session.current === scope) session.current = null;
      window.clearTimeout(timer);
      unsubscribe();
      window.removeEventListener('blur', foregroundLost);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [list, onClear, open, profileId, refresh]);

  async function revokeDevice(deviceId: string) {
    const scope = session.current;
    if (!scope || publishing || checking || revocation.current || !revoke || roster?.status !== 'ready' || !roster.canRevoke) return;
    revocation.current = scope;
    setPending(true);
    setNotice(undefined);
    setPublication(undefined);
    setCheckResult(undefined);
    let reply: FriendsDeviceRevocationResult;
    try {
      reply = await revoke(profileId, deviceId, roster.rosterHead);
    } catch {
      reply = { status: 'unavailable' };
    } finally {
      revocation.current = null;
      setPending(false);
    }
    if (session.current !== scope) return;
    setRoster(undefined);
    if (reply.status === 'locked' || document.hidden || !document.hasFocus()) {
      setOpen(false);
      return;
    }
    if (reply.status !== 'cancelled') setNotice(reply.status);
    setRefresh(value => value + 1);
  }

  async function publishRoster() {
    const scope = session.current;
    if (!scope || publishing || checking || revocation.current || !publish || roster?.status !== 'ready' || !roster.canRevoke) return;
    setPublishing(true);
    setPublication(undefined);
    try {
      const outcome = await publish(profileId, roster.rosterHead);
      if (session.current !== scope) return;
      if (outcome.status === 'locked' || document.hidden || !document.hasFocus()) {
        setRoster(undefined);
        setOpen(false);
        return;
      }
      setPublication(outcome);
    } catch {
      if (session.current === scope) setPublication({ status: 'unavailable' });
    } finally {
      setPublishing(false);
    }
  }

  async function checkRoster() {
    const scope = session.current;
    if (!scope || publishing || checking || revocation.current || !refreshRoster) return;
    setChecking(true);
    setCheckResult(undefined);
    try {
      const outcome = await refreshRoster(profileId);
      if (session.current !== scope) return;
      if (outcome.status === 'locked' || document.hidden || !document.hasFocus()) {
        setRoster(undefined);
        setOpen(false);
        return;
      }
      setCheckResult(outcome);
      if (outcome.status === 'updated') {
        setRoster(undefined);
        setPublication(undefined);
        setRefresh(value => value + 1);
      }
    } catch {
      if (session.current === scope) setCheckResult({ status: 'unavailable' });
    } finally {
      setChecking(false);
    }
  }

  function publicationMessage() {
    if (publishing) return t('Публикуем реестр устройств…');
    if (publication?.status === 'unavailable') return t('Не удалось опубликовать реестр устройств.');
    if (publication?.status !== 'checked') return null;
    const { accepted, pending, quarantined } = publication;
    if (!accepted && !pending && !quarantined) return t('На этом устройстве нет действующих допусков к Relay.');
    return t('Подтвердили реестр: {0}. Ожидают обновления: {1}. В карантине: {2}.', accepted, pending, quarantined);
  }

  return <>
    <Button type="button" aria-haspopup="dialog" onClick={event => {
      trigger.current = event.currentTarget;
      setRoster(undefined);
      setNotice(undefined);
      setPublication(undefined);
      setCheckResult(undefined);
      setOpen(true);
    }}>{t('Мои устройства Paw')}</Button>
    {open && <Modal title={t('Мои устройства Paw')} className="friends-device-roster" onClose={() => {
      restoreFocus.current = true;
      session.current = null;
      setRoster(undefined);
      setOpen(false);
    }}>
      {notice && <p role="status">{t(notice === 'revoked'
        ? 'Устройство отозвано в локальном реестре Paw.' : 'Не удалось отозвать устройство.')}</p>}
      {pending ? <p role="status">{t('Ожидаем подтверждения отзыва…')}</p> : roster?.status === 'ready' ? <>
        <p>{t('Реестр устройств действует до')} <time dateTime={new Date(roster.expiresAtMs).toISOString()}>
          {new Date(roster.expiresAtMs).toLocaleString(language === 'ru' ? 'ru-RU' : 'en-US')}</time></p>
        <ul className="form-fields">
          {roster.devices.map(({ deviceId, current }) => <li key={deviceId}>
            <strong>{t(current ? 'Это устройство' : 'Подтверждённое устройство')}</strong><br/>
            <code>{deviceId}</code>
            {revoke && roster.canRevoke && !current && <div>
              <Button type="button" variant="quiet" disabled={publishing || checking} aria-label={`${t('Отозвать устройство')} ${deviceId}`}
                onClick={() => void revokeDevice(deviceId)}>{t('Отозвать устройство')}</Button>
            </div>}
          </li>)}
        </ul>
        {publish && roster.canRevoke && <Button type="button" variant="quiet" disabled={publishing || checking}
          onClick={() => void publishRoster()}>{t('Обновить реестр на моих Relay')}</Button>}
        {(publishing || publication) && <p role="status">{publicationMessage()}</p>}
      </> : <p role="status">{t(roster?.status === 'roster-expired' ? 'Срок действия реестра устройств истёк.'
        : roster ? 'Реестр устройств Paw недоступен.' : 'Загружаем список устройств…')}</p>}
      {!pending && refreshRoster && roster && <Button type="button" variant="quiet" disabled={checking || publishing}
        onClick={() => void checkRoster()}>{t('Проверить реестр на моих Relay')}</Button>}
      {(checking || checkResult) && <p role="status">{t(checking ? 'Проверяем реестр устройств…'
        : checkResult?.status === 'updated' ? 'Получена более свежая подписанная ревизия.'
        : checkResult?.status === 'unchanged' ? 'Relay подтвердил эту ревизию реестра.'
        : 'Не удалось подтвердить реестр на доступных Relay.')}</p>}
    </Modal>}
  </>;
}
