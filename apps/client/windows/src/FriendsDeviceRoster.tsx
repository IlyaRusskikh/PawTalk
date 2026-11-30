import { useLayoutEffect, useRef, useState } from 'react';
import { Modal } from './Modal';
import { Button } from './ui/Button';
import { t, useLanguage } from './i18n';

export type FriendsDeviceRosterAccess = {
  list(profileId: string): Promise<FriendsDeviceRosterResult>;
  onClear(callback: () => void): () => void;
};

export function FriendsDeviceRoster({ profileId, list, onClear }: FriendsDeviceRosterAccess & { profileId: string }) {
  const [open, setOpen] = useState(false);
  const [roster, setRoster] = useState<FriendsDeviceRosterResult>();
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
    let active = true;
    let timer: number | undefined;
    function clear() {
      active = false;
      setRoster(undefined);
      setOpen(false);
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
    const unsubscribe = onClear(clear);
    window.addEventListener('blur', clear);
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
      window.clearTimeout(timer);
      unsubscribe();
      window.removeEventListener('blur', clear);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [list, onClear, open, profileId]);

  return <>
    <Button type="button" aria-haspopup="dialog" onClick={event => {
      trigger.current = event.currentTarget;
      setRoster(undefined);
      setOpen(true);
    }}>{t('Мои устройства Paw')}</Button>
    {open && <Modal title={t('Мои устройства Paw')} className="friends-device-roster" onClose={() => {
      restoreFocus.current = true;
      setRoster(undefined);
      setOpen(false);
    }}>
      {roster?.status === 'ready' ? <>
        <p>{t('Реестр устройств действует до')} <time dateTime={new Date(roster.expiresAtMs).toISOString()}>
          {new Date(roster.expiresAtMs).toLocaleString(language === 'ru' ? 'ru-RU' : 'en-US')}</time></p>
        <ul className="form-fields">
          {roster.devices.map(({ deviceId, current }) => <li key={deviceId}>
            <strong>{t(current ? 'Это устройство' : 'Подтверждённое устройство')}</strong><br/>
            <code>{deviceId}</code>
          </li>)}
        </ul>
      </> : <p role="status">{t(roster?.status === 'roster-expired' ? 'Срок действия реестра устройств истёк.'
        : roster ? 'Реестр устройств Paw недоступен.' : 'Загружаем список устройств…')}</p>}
    </Modal>}
  </>;
}
