import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { Modal } from './Modal';
import { t } from './i18n';
import { Button } from './ui/Button';

export type FriendsAlternateDeviceAccess = {
  list: NonNullable<NonNullable<Window['desktop']>['listFriendsAlternateDevices']>;
  request: NonNullable<NonNullable<Window['desktop']>['requestFriendsAlternateDevice']>;
};

export function FriendsAlternateDevicesDialog({ peerId, sendToken, list, request, isCurrent, onClose, onLocked }: FriendsAlternateDeviceAccess & {
  peerId: string;
  sendToken: string;
  isCurrent(): boolean;
  onClose(): void;
  onLocked(): void;
}) {
  const id = useId();
  const active = useRef(false);
  const requesting = useRef(false);
  const [devices, setDevices] = useState<FriendsAlternateDevice[]>();
  const [selected, setSelected] = useState<string>();
  const [status, setStatus] = useState<'loading' | 'ready' | 'unavailable' | 'requesting' | 'error' | 'requested'>('loading');

  useLayoutEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);

  useEffect(() => {
    let cancelled = false;
    function current() {
      return !cancelled && active.current && isCurrent();
    }
    async function load() {
      try {
        if (!current()) return;
        const result = await list(peerId, sendToken);
        if (!current()) return;
        if (result.status === 'locked') onLocked();
        else if (result.status !== 'ready') setStatus('unavailable');
        else {
          setDevices(result.devices);
          setStatus('ready');
        }
      } catch {
        if (current()) setStatus('unavailable');
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [isCurrent, list, onLocked, peerId, sendToken]);

  async function requestSelected() {
    if (!active.current || !isCurrent() || requesting.current ||
        (status !== 'ready' && status !== 'error') || !selected || !devices?.some(device => device.token === selected)) return;
    requesting.current = true;
    setStatus('requesting');
    try {
      const result = await request(peerId, selected);
      if (!active.current || !isCurrent()) return;
      if (result.status === 'locked') onLocked();
      else if (result.status === 'requested') {
        setDevices(undefined);
        setSelected(undefined);
        setStatus('requested');
      } else setStatus('error');
    } catch {
      if (active.current && isCurrent()) setStatus('error');
    } finally {
      requesting.current = false;
    }
  }

  return <Modal title={t('Подключить другое устройство')} onClose={onClose}>
    <form aria-busy={status === 'loading' || status === 'requesting' || undefined} onSubmit={event => {
      event.preventDefault();
      void requestSelected();
    }}>
      {status === 'loading' && <p role="status">{t('Проверяем устройства…')}</p>}
      {(status === 'unavailable' || (status === 'ready' && !devices?.length)) &&
        <p role="status">{t('Сейчас нет доступных устройств для подключения.')}</p>}
      {!!devices?.length && <div className="form-fields">
        <label htmlFor={id}>{t('Устройство собеседника')}
          <select id={id} dir="auto" disabled={status === 'requesting'}
            value={selected ? String(devices.findIndex(device => device.token === selected)) : ''}
            onChange={event => {
              const index = event.target.value === '' ? -1 : Number(event.target.value);
              setSelected(devices[index]?.token);
            }}>
            <option value="">{t('Выберите устройство')}</option>
            {devices.map((device, index) => <option key={device.token} value={index}>{device.label}</option>)}
          </select>
        </label>
      </div>}
      {status === 'error' && <p className="text-error" role="alert">{t('Не удалось запросить подключение.')}</p>}
      {status === 'requested' && <p role="status">{t('Запрос добавлен. Нужно подтверждение собеседника.')}</p>}
      <div className="modal-actions">
        <Button type="button" onClick={onClose} autoFocus>{t(status === 'requested' || status === 'requesting' ? 'Закрыть' : 'Подождать')}</Button>
        {!!devices?.length && <Button type="submit" variant="primary" disabled={!selected || status === 'requesting'}>
          {t(status === 'requesting' ? 'Запрашиваем подключение…' : 'Запросить подключение')}
        </Button>}
      </div>
    </form>
  </Modal>;
}
