import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { Modal } from './Modal';
import { t } from './i18n';
import { Button } from './ui/Button';

export type FriendsAlternateDeviceAccess = {
  list: NonNullable<NonNullable<Window['desktop']>['listFriendsAlternateDevices']>;
  request: NonNullable<NonNullable<Window['desktop']>['requestFriendsAlternateDevice']>;
};

export type FriendsAlternateInvitationAccess = {
  list: NonNullable<NonNullable<Window['desktop']>['listFriendsAlternateInvitations']>;
  accept: NonNullable<NonNullable<Window['desktop']>['acceptFriendsAlternateInvitation']>;
};

type AlternateMode = ({ mode: 'outgoing' } & FriendsAlternateDeviceAccess) |
  ({ mode: 'incoming' } & FriendsAlternateInvitationAccess);

export function FriendsAlternateDevicesDialog(props: AlternateMode & {
  peerId: string;
  sendToken: string;
  isCurrent(): boolean;
  onClose(): void;
  onLocked(): void;
  onAccepted?(): void;
}) {
  const { peerId, sendToken, list, isCurrent, onClose, onLocked } = props;
  const incoming = props.mode === 'incoming';
  const id = useId();
  const active = useRef(false);
  const requesting = useRef(false);
  const [choices, setChoices] = useState<FriendsAlternateInvitation[]>();
  const [selected, setSelected] = useState<string>();
  const choice = choices?.find(item => item.token === selected);
  const [status, setStatus] = useState<'loading' | 'ready' | 'unavailable' | 'submitting' | 'error' | 'done'>('loading');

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
          setChoices('items' in result ? result.items : result.devices);
          setStatus('ready');
        }
      } catch {
        if (current()) setStatus('unavailable');
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [isCurrent, list, onLocked, peerId, sendToken]);

  async function submitChoice() {
    if (!active.current || !isCurrent() || requesting.current ||
        (status !== 'ready' && status !== 'error') || !choice) return;
    requesting.current = true;
    setStatus('submitting');
    try {
      const result = await (props.mode === 'incoming' ? props.accept(peerId, choice.token) : props.request(peerId, choice.token));
      if (!active.current || !isCurrent()) return;
      if (result.status === 'locked') onLocked();
      else if (result.status === (incoming ? 'accepted' : 'requested')) {
        setChoices(undefined);
        setSelected(undefined);
        setStatus('done');
        if (incoming) props.onAccepted?.();
      } else setStatus('error');
    } catch {
      if (active.current && isCurrent()) setStatus('error');
    } finally {
      requesting.current = false;
    }
  }

  return <Modal title={t(incoming ? 'Запросы на подключение' : 'Подключить другое устройство')} onClose={onClose}>
    <form aria-busy={status === 'loading' || status === 'submitting' || undefined} onSubmit={event => {
      event.preventDefault();
      void submitChoice();
    }}>
      {status === 'loading' && <p role="status">{t(incoming ? 'Проверяем запросы…' : 'Проверяем устройства…')}</p>}
      {status === 'unavailable' && incoming && <p role="status">{t('Не удалось загрузить запросы на подключение.')}</p>}
      {((status === 'unavailable' && !incoming) || (status === 'ready' && !choices?.length)) &&
        <p role="status">{t(incoming ? 'Нет запросов на подключение.' : 'Сейчас нет доступных устройств для подключения.')}</p>}
      {!!choices?.length && <div className="form-fields">
        <label htmlFor={id}>{t(incoming ? 'Запрос от собеседника' : 'Устройство собеседника')}
          <select id={id} dir="auto" disabled={status === 'submitting'}
            value={choice ? String(choices.indexOf(choice)) : ''}
            onChange={event => {
              const index = event.target.value === '' ? -1 : Number(event.target.value);
              setSelected(choices[index]?.token);
            }}>
            <option value="">{t(incoming ? 'Выберите запрос' : 'Выберите устройство')}</option>
            {choices.map((item, index) => <option key={item.token} value={index}>{item.label}</option>)}
          </select>
        </label>
      </div>}
      {incoming && choice?.authorized && <p role="status">{t('Вы уже подтвердили этот запрос.')}</p>}
      {status === 'error' && <p className="text-error" role="alert">
        {t(incoming ? 'Не удалось подтвердить подключение.' : 'Не удалось запросить подключение.')}
      </p>}
      {status === 'done' && <p role="status">
        {t(incoming ? 'Запрос принят. Ожидаем подтверждения подключения.' : 'Запрос добавлен. Нужно подтверждение собеседника.')}
      </p>}
      <div className="modal-actions">
        <Button type="button" onClick={onClose} autoFocus>{t(incoming || status === 'done' || status === 'submitting' ? 'Закрыть' : 'Подождать')}</Button>
        {!!choices?.length && <Button type="submit" variant="primary" disabled={!choice || status === 'submitting'}>
          {t(incoming
            ? status === 'submitting' ? 'Подтверждаем подключение…' : choice?.authorized ? 'Повторить подключение' : 'Подтвердить подключение'
            : status === 'submitting' ? 'Запрашиваем подключение…' : 'Запросить подключение')}
        </Button>}
      </div>
    </form>
  </Modal>;
}
