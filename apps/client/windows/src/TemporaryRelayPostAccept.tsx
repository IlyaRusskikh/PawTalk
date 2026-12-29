import { useState } from 'react';
import { t } from './i18n';
import { Button } from './ui/Button';

type Listing = Extract<Awaited<ReturnType<NonNullable<NonNullable<Window['desktop']>['listTemporaryPostAcceptFriends']>>>,
  { status: 'ready' }>;

export function TemporaryRelayPostAccept({ serverId }: { serverId: string }) {
  const list = window.desktop?.listTemporaryPostAcceptFriends;
  const choose = window.desktop?.chooseTemporaryPostAcceptFriend;
  const [items, setItems] = useState<Listing['items']>();
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<'active' | 'waiting' | 'unavailable'>();
  if (!list || !choose) return null;

  async function refresh() {
    if (!list || busy) return;
    setBusy(true);
    try {
      const result = await list(serverId);
      setItems(result.status === 'ready' ? result.items : undefined);
      if (result.status !== 'ready') setNotice('unavailable');
    } catch { setNotice('unavailable'); }
    finally { setBusy(false); }
  }

  async function connect(peerId: string, peerDeviceId: string) {
    if (!choose || busy) return;
    setBusy(true);
    try {
      const result = await choose(serverId, peerId, peerDeviceId);
      if (result.status !== 'cancelled') setNotice(result.status);
      if (result.status === 'active' || result.status === 'waiting') {
        const updated = await list?.(serverId);
        if (updated?.status === 'ready') setItems(updated.items);
      }
    } catch { setNotice('unavailable'); }
    finally { setBusy(false); }
  }

  return <section className="form-fields" aria-label={t('Друзья во временном Relay')}>
    <Button type="button" disabled={busy} onClick={() => void refresh()}>{t('Показать друзей для временного Relay')}</Button>
    {items?.length === 0 && <p>{t('Подходящих друзей пока нет.')}</p>}
    {items?.map(peer => <div key={peer.peerId}>
      <p>{peer.alias || `${t('Контакт')} ${peer.peerId.slice(0, 12)}`}</p>
      {peer.devices.map(device => <div key={device.deviceId}>
        <span>{t('Устройство')} {device.deviceId.slice(0, 12)} </span>
        <Button type="button" disabled={busy} onClick={() => void connect(peer.peerId, device.deviceId)}>
          {device.selected ? t('Повторить проверку допуска') : t('Подключить через эту комнату')}
        </Button>
      </div>)}
    </div>)}
    {notice === 'waiting' && <p role="status">{t('Ожидается подтверждение на другом устройстве.')}</p>}
    {notice === 'active' && <p role="status">{t('Доставка через эту комнату разрешена.')}</p>}
    {notice === 'unavailable' && <p role="status">{t('Доступ сейчас не подтверждён. Повторите проверку позже.')}</p>}
  </section>;
}
