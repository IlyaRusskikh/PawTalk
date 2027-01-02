import { useLayoutEffect, useRef, useState } from 'react';
import { Button } from './ui/Button';
import { t } from './i18n';

type Props = {
  load(cursor: string | null): Promise<FriendsOwnDeviceRelayPage>;
  apply(token: string): Promise<FriendsOwnDeviceRelayResult>;
  reviewTransport?(reviewText: string): Promise<FriendsOwnDeviceTransportVoteResult>;
  onClose(): void;
  onLocked(): void;
};

const phaseText: Record<Extract<FriendsOwnDeviceRelayPage, { status: 'ready' }>['phase'], string> = {
  off: 'Relay для этого устройства не выбран.',
  'awaiting-permission': 'Ожидаем разрешения на синхронизацию между устройствами.',
  establishing: 'Устанавливаем защищённое соединение между устройствами.',
  ready: 'Защищённое соединение настроено.',
  unavailable: 'Выбранный Relay сейчас недоступен для синхронизации.',
};

export function FriendsOwnDeviceRelay({ load, apply, reviewTransport, onClose, onLocked }: Props) {
  const [page, setPage] = useState<FriendsOwnDeviceRelayPage>();
  const [laterPage, setLaterPage] = useState(false);
  const [working, setWorking] = useState(false);
  const [notice, setNotice] = useState<string>();
  const [transportReview, setTransportReview] = useState('');
  const [transportVote, setTransportVote] = useState('');
  const generation = useRef(0);
  const pending = useRef(false);
  const panel = useRef<HTMLElement>(null);
  const restoreFocus = useRef(false);

  async function run(cursor: string | null, choice?: string) {
    if (pending.current) return;
    pending.current = true;
    const turn = ++generation.current;
    const current = () => turn === generation.current && !document.hidden && document.hasFocus();
    const wereControlsFocused = Boolean(choice && panel.current?.contains(document.activeElement));
    setWorking(true);
    setNotice(undefined);
    try {
      if (choice) {
        setTransportVote('');
        const result = await apply(choice);
        if (!current()) return;
        if (result.status === 'locked') { onLocked(); return; }
        if (result.status === 'unavailable') setNotice('Выбор Relay устарел. Проверьте доступные узлы.');
      }
      const loaded = await load(cursor);
      if (!current()) return;
      if (loaded.status === 'locked') { onLocked(); return; }
      setLaterPage(cursor !== null);
      setPage(loaded);
    } catch {
      if (current()) {
        setLaterPage(cursor !== null);
        setPage({ status: 'unavailable' });
      }
    } finally {
      if (turn === generation.current) {
        pending.current = false;
        restoreFocus.current = wereControlsFocused && current();
        setWorking(false);
      }
    }
  }

  async function signTransport() {
    if (pending.current || !reviewTransport || transportReview.length > 1800 || !transportReview.length) return;
    pending.current = true;
    const turn = ++generation.current;
    const current = () => turn === generation.current && !document.hidden && document.hasFocus();
    setWorking(true);
    setNotice(undefined);
    setTransportVote('');
    try {
      const result = await reviewTransport(transportReview);
      if (!current()) return;
      if (result.status === 'locked') { onLocked(); return; }
      if (result.status === 'signed') {
        setTransportVote(result.code);
        setNotice('Подтверждение создано. Передайте этот код только оператору выбранного Relay.');
      } else if (result.status === 'unavailable') setNotice('Пакет подтверждения устарел или не подходит выбранному Relay.');
    } catch { if (current()) setNotice('Не удалось подтвердить пакет для выбранного Relay.'); }
    finally {
      if (turn === generation.current) { pending.current = false; setWorking(false); }
    }
  }

  useLayoutEffect(() => {
    void run(null);
    return () => { generation.current++; pending.current = false; };
  }, []);

  useLayoutEffect(() => {
    if (working || !restoreFocus.current) return;
    restoreFocus.current = false;
    if (!document.hidden && document.hasFocus() && document.activeElement === document.body) panel.current?.focus();
  }, [working]);

  return <section ref={panel} tabIndex={-1} className="form-fields" aria-label={t('Relay для синхронизации устройства')}>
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
      </ul> : <p>{t(laterPage || page.nextCursor
        ? 'На этой странице нет Relay с действующим допуском.' : 'Нет доступных Relay для этого устройства.')}</p>}
      <div>
        {page.nextCursor && <Button type="button" variant="quiet" disabled={working}
          onClick={() => void run(page.nextCursor)}>{t('Следующая страница Relay')}</Button>}
        {page.clearToken && <Button type="button" variant="quiet" disabled={working}
          onClick={() => void run(null, page.clearToken ?? undefined)}>{t('Убрать выбранный Relay')}</Button>}
      </div>
      {page.canReviewContentTransport && page.selected && reviewTransport && <div className="form-fields">
        <p>{t('Для переноса данных оба устройства должны подтвердить точную пару. Вставьте пакет оператора на каждом устройстве. После выдачи допуска отдельно выберите категорию и диалог.')}</p>
        <label htmlFor="own-content-transport-review">{t('Пакет подтверждения от оператора')}</label>
        <textarea id="own-content-transport-review" value={transportReview} maxLength={1800} disabled={working}
          onChange={event => { setTransportReview(event.target.value); setTransportVote(''); }}/>
        <Button type="button" variant="quiet" disabled={working || !transportReview.length}
          onClick={() => void signTransport()}>{t('Проверить и подтвердить допуск')}</Button>
        {transportVote && <>
          <label htmlFor="own-content-transport-vote">{t('Подписанное подтверждение для оператора')}</label>
          <textarea id="own-content-transport-vote" readOnly value={transportVote} onFocus={event => event.currentTarget.select()}/>
        </>}
      </div>}
    </> : <p role="status">{t(page ? 'Список Relay недоступен.' : 'Загружаем доступные Relay…')}</p>}
    <div>
      <Button type="button" variant="quiet" disabled={working} onClick={() => void run(null)}>
        {t(laterPage ? 'К началу списка Relay' : 'Обновить состояние')}
      </Button>
      <Button type="button" variant="quiet" onClick={onClose}>{t('Закрыть')}</Button>
    </div>
  </section>;
}
