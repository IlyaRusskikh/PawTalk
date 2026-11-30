import { useLayoutEffect, useRef, useState } from 'react';
import { Button } from './ui/Button';
import { t } from './i18n';

type Props = {
  load(cursor: string | null): Promise<FriendsOwnDeviceRelayPage>;
  apply(token: string): Promise<FriendsOwnDeviceRelayResult>;
  onClose(): void;
};

const phaseText: Record<Extract<FriendsOwnDeviceRelayPage, { status: 'ready' }>['phase'], string> = {
  off: 'Relay для этого устройства не выбран.',
  'awaiting-permission': 'Ожидаем разрешения на синхронизацию между устройствами.',
  establishing: 'Устанавливаем защищённое соединение между устройствами.',
  ready: 'Защищённое соединение настроено.',
  unavailable: 'Выбранный Relay сейчас недоступен для синхронизации.',
};

export function FriendsOwnDeviceRelay({ load, apply, onClose }: Props) {
  const [page, setPage] = useState<FriendsOwnDeviceRelayPage>();
  const [working, setWorking] = useState(false);
  const [notice, setNotice] = useState<string>();
  const generation = useRef(0);
  const pending = useRef(false);

  async function run(cursor: string | null, choice?: string) {
    if (pending.current) return;
    pending.current = true;
    const turn = ++generation.current;
    const current = () => turn === generation.current && !document.hidden && document.hasFocus();
    setWorking(true);
    setNotice(undefined);
    try {
      if (choice) {
        const result = await apply(choice);
        if (!current()) return;
        if (result.status === 'locked') { onClose(); return; }
        if (result.status === 'unavailable') setNotice('Выбор Relay устарел. Проверьте доступные узлы.');
      }
      const loaded = await load(cursor);
      if (!current()) return;
      if (loaded.status === 'locked') { onClose(); return; }
      setPage(loaded);
    } catch {
      if (current()) setPage({ status: 'unavailable' });
    } finally {
      if (turn === generation.current) {
        pending.current = false;
        setWorking(false);
      }
    }
  }

  useLayoutEffect(() => {
    void run(null);
    return () => { generation.current++; pending.current = false; };
  }, []);

  return <section className="form-fields" aria-label={t('Relay для синхронизации устройства')}>
    {notice && <p role="status">{t(notice)}</p>}
    {page?.status === 'ready' ? <>
      <p role="status">{t(phaseText[page.phase])}{page.selected && <> <span>{page.selected.origin}</span></>}</p>
      {page.choices.length ? <ul className="form-fields">
        {page.choices.map(({ token, route, selected }) => <li key={token}>
          <span>{route.origin}</span>{' '}
          <Button type="button" variant="quiet" disabled={working || selected}
            aria-label={`${t('Выбрать Relay')} ${route.origin}`} onClick={() => void run(null, token)}>
            {t(selected ? 'Выбран' : 'Выбрать Relay')}
          </Button>
        </li>)}
      </ul> : <p>{t('Нет доступных Relay для этого устройства.')}</p>}
      <div>
        {page.nextCursor && <Button type="button" variant="quiet" disabled={working}
          onClick={() => void run(page.nextCursor)}>{t('Показать ещё Relay')}</Button>}
        {page.clearToken && <Button type="button" variant="quiet" disabled={working}
          onClick={() => void run(null, page.clearToken ?? undefined)}>{t('Убрать выбранный Relay')}</Button>}
      </div>
    </> : <p role="status">{t(page ? 'Список Relay недоступен.' : 'Загружаем доступные Relay…')}</p>}
    <div>
      <Button type="button" variant="quiet" disabled={working} onClick={() => void run(null)}>{t('Обновить состояние')}</Button>
      <Button type="button" variant="quiet" onClick={onClose}>{t('Закрыть')}</Button>
    </div>
  </section>;
}
