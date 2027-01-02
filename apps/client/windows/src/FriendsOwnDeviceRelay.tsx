import { useLayoutEffect, useRef, useState } from 'react';
import { Button } from './ui/Button';
import { t } from './i18n';

type Props = {
  load(cursor: string | null): Promise<FriendsOwnDeviceRelayPage>;
  apply(token: string): Promise<FriendsOwnDeviceRelayResult>;
  reviewTransport?(reviewText: string): Promise<FriendsOwnDeviceTransportVoteResult>;
  reviewContent?(peerId: string, category: string, reviewText: string | null): Promise<FriendsOwnDeviceContentVoteResult>;
  listContacts?(cursor: string | null): Promise<FriendsDirectoryPage>;
  readHistory?(peerId: string, cursor: string | null): Promise<FriendsHistoryPage>;
  checkPreview?(peerId: string): Promise<FriendsOwnPreviewConsentResult>;
  queuePreview?(peerId: string, approvalDigest: string, role: 'sender' | 'recipient',
    messageId: string | null): Promise<FriendsOwnPreviewTransferResult>;
  checkText?(peerId: string): Promise<FriendsOwnPreviewConsentResult>;
  queueText?(peerId: string, approvalDigest: string, role: 'sender' | 'recipient'): Promise<FriendsOwnPreviewTransferResult>;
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

export function FriendsOwnDeviceRelay({ load, apply, reviewTransport, reviewContent,
  listContacts, readHistory, checkPreview, queuePreview, checkText, queueText, onClose, onLocked }: Props) {
  const [page, setPage] = useState<FriendsOwnDeviceRelayPage>();
  const [laterPage, setLaterPage] = useState(false);
  const [working, setWorking] = useState(false);
  const [notice, setNotice] = useState<string>();
  const [transportReview, setTransportReview] = useState('');
  const [transportVote, setTransportVote] = useState('');
  const [contentPeerId, setContentPeerId] = useState('');
  const [contentCategory, setContentCategory] = useState('text-history');
  const [contentReview, setContentReview] = useState('');
  const [contentCode, setContentCode] = useState('');
  const [contacts, setContacts] = useState<Extract<FriendsDirectoryPage, { status: 'ready' }>['rows']>([]);
  const [contactsCursor, setContactsCursor] = useState<string | null>(null);
  const [previewDigest, setPreviewDigest] = useState('');
  const [textDigest, setTextDigest] = useState('');
  const [previewRows, setPreviewRows] = useState<Extract<FriendsHistoryPage, { status: 'ready' }>['items']>([]);
  const [previewCursor, setPreviewCursor] = useState<string | null>(null);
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
        setContentCode('');
        setPreviewDigest('');
        setTextDigest('');
        setPreviewRows([]);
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

  async function signContent() {
    if (pending.current || !reviewContent || !/^[a-f0-9]{64}$/.test(contentPeerId) ||
        contentReview.length > 2400) return;
    pending.current = true;
    const turn = ++generation.current;
    const current = () => turn === generation.current && !document.hidden && document.hasFocus();
    setWorking(true);
    setNotice(undefined);
    setContentCode('');
    setPreviewDigest('');
    setTextDigest('');
    setPreviewRows([]);
    try {
      const result = await reviewContent(contentPeerId, contentCategory, contentReview || null);
      if (!current()) return;
      if (result.status === 'locked') { onLocked(); return; }
      if (result.status === 'signed') {
        setContentCode(result.code);
        setNotice('Категория подтверждена на этом устройстве. Для начала обмена подтвердите тот же код на втором устройстве.');
      } else if (result.status === 'unavailable') {
        setNotice('Сначала получите действующий допуск к этой паре от выбранного Relay и проверьте дружбу с контактом.');
      }
    } catch { if (current()) setNotice('Не удалось подтвердить перенос данных.'); }
    finally { if (turn === generation.current) { pending.current = false; setWorking(false); } }
  }

  async function loadContactsPage(cursor: string | null) {
    if (pending.current || !listContacts) return;
    pending.current = true;
    const turn = ++generation.current;
    const current = () => turn === generation.current && !document.hidden && document.hasFocus();
    setWorking(true);
    try {
      const reply = await listContacts(cursor);
      if (!current()) return;
      if (reply.status === 'ready') {
        setContacts(previous => cursor === null ? reply.rows : [...previous, ...reply.rows]);
        setContactsCursor(reply.nextCursor);
      } else setNotice('Список контактов сейчас недоступен.');
    } catch { if (current()) setNotice('Список контактов сейчас недоступен.'); }
    finally { if (turn === generation.current) { pending.current = false; setWorking(false); } }
  }

  async function checkThumbnailConsent() {
    if (pending.current || !checkPreview || !/^[a-f0-9]{64}$/.test(contentPeerId)) return;
    pending.current = true;
    const turn = ++generation.current;
    const current = () => turn === generation.current && !document.hidden && document.hasFocus();
    setWorking(true);
    setPreviewDigest('');
    try {
      const reply = await checkPreview(contentPeerId);
      if (!current()) return;
      if (reply.status === 'locked') { onLocked(); return; }
      if (reply.status === 'ready') { setPreviewDigest(reply.approvalDigest);
        setNotice('Оба устройства подтвердили перенос миниатюр для выбранного диалога.'); }
      else setNotice('Перенос миниатюр ждёт подтверждения категории на обоих устройствах.');
    } catch { if (current()) setNotice('Не удалось проверить согласие на миниатюры.'); }
    finally { if (turn === generation.current) { pending.current = false; setWorking(false); } }
  }

  async function loadPreviews(cursor: string | null) {
    if (pending.current || !readHistory || !previewDigest || !contentPeerId) return;
    pending.current = true;
    const turn = ++generation.current;
    const current = () => turn === generation.current && !document.hidden && document.hasFocus();
    setWorking(true);
    try {
      const reply = await readHistory(contentPeerId, cursor);
      if (!current()) return;
      if (reply.status === 'ready') {
        const rows = reply.items.filter(item => item.direction !== 'outgoing' &&
          item.attachmentThumbnailAvailable === true);
        setPreviewRows(previous => cursor === null ? rows : [...previous, ...rows]);
        setPreviewCursor(reply.nextCursor);
      } else setNotice('История миниатюр сейчас недоступна.');
    } catch { if (current()) setNotice('История миниатюр сейчас недоступна.'); }
    finally { if (turn === generation.current) { pending.current = false; setWorking(false); } }
  }

  async function checkTextConsent() {
    if (pending.current || !checkText || !/^[a-f0-9]{64}$/.test(contentPeerId)) return;
    pending.current = true;
    const turn = ++generation.current;
    const current = () => turn === generation.current && !document.hidden && document.hasFocus();
    setWorking(true);
    setTextDigest('');
    try {
      const reply = await checkText(contentPeerId);
      if (!current()) return;
      if (reply.status === 'locked') { onLocked(); return; }
      if (reply.status === 'ready') { setTextDigest(reply.approvalDigest);
        setNotice('Оба устройства подтвердили перенос текста для выбранного диалога.'); }
      else setNotice('Перенос текста ждёт подтверждения категории на обоих устройствах.');
    } catch { if (current()) setNotice('Не удалось проверить согласие на текст.'); }
    finally { if (turn === generation.current) { pending.current = false; setWorking(false); } }
  }

  async function queueHistory(role: 'sender' | 'recipient') {
    if (pending.current || !queueText || !textDigest || !contentPeerId) return;
    pending.current = true;
    const turn = ++generation.current;
    const current = () => turn === generation.current && !document.hidden && document.hasFocus();
    setWorking(true);
    try {
      const reply = await queueText(contentPeerId, textDigest, role);
      if (!current()) return;
      if (reply.status === 'locked') { onLocked(); return; }
      setNotice(reply.status === 'queued' ? 'Перенос текста поставлен в очередь для выбранного устройства.' :
        reply.status === 'cancelled' ? 'Перенос отменён.' :
          'Согласие или текстовая история устарели. Обновите список.');
    } catch { if (current()) setNotice('Не удалось поставить текст в очередь.'); }
    finally { if (turn === generation.current) { pending.current = false; setWorking(false); } }
  }

  async function queueThumbnail(role: 'sender' | 'recipient', messageId: string | null) {
    if (pending.current || !queuePreview || !previewDigest || !contentPeerId ||
        role === 'sender' && !previewRows.some(row => row.messageId === messageId)) return;
    pending.current = true;
    const turn = ++generation.current;
    const current = () => turn === generation.current && !document.hidden && document.hasFocus();
    setWorking(true);
    try {
      const reply = await queuePreview(contentPeerId, previewDigest, role, messageId);
      if (!current()) return;
      if (reply.status === 'locked') { onLocked(); return; }
      setNotice(reply.status === 'queued' ? 'Перенос поставлен в очередь для выбранного устройства.' :
        reply.status === 'cancelled' ? 'Перенос отменён.' : 'Согласие или источник устарели. Обновите список.');
    } catch { if (current()) setNotice('Не удалось поставить перенос в очередь.'); }
    finally { if (turn === generation.current) { pending.current = false; setWorking(false); } }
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
      {page.canReviewContentTransport && page.selected && reviewContent && <div className="form-fields">
        <p>{t('После выдачи допуска к паре выберите категорию и контакт. Оба устройства подтверждают один код; прежнее согласие на другую категорию не действует.')}</p>
        <p>{t('Контакт для переноса')}: {contentPeerId ? `${contentPeerId.slice(0, 8)}…` : t('Не выбран')}</p>
        {listContacts && <Button type="button" variant="quiet" disabled={working}
          onClick={() => void loadContactsPage(null)}>{t('Выбрать контакт')}</Button>}
        {contacts.length > 0 && <ul className="form-fields">{contacts.filter(row => !('direction' in row)).map(row =>
          <li key={row.peerId}><Button type="button" variant="quiet" disabled={working}
            onClick={() => { setContentPeerId(row.peerId); setContentCode(''); setPreviewDigest(''); setTextDigest('');
              setPreviewRows([]); setPreviewCursor(null); }}>
            {t('Выбрать')} <bdi>{'alias' in row && row.alias || `${row.peerId.slice(0, 8)}…`}</bdi>
          </Button></li>)}</ul>}
        {contactsCursor && <Button type="button" variant="quiet" disabled={working}
          onClick={() => void loadContactsPage(contactsCursor)}>{t('Показать ещё диалоги')}</Button>}
        <label htmlFor="own-content-category">{t('Категория переноса')}</label>
        <select id="own-content-category" value={contentCategory} disabled={working}
          onChange={event => { setContentCategory(event.target.value); setContentCode(''); setPreviewDigest(''); setTextDigest(''); }}>
          <option value="text-history">{t('Текстовая история')}</option>
          <option value="thumbnail">{t('Миниатюры')}</option>
          <option value="poll">{t('Опросы')}</option>
          <option value="checklist">{t('Чек-листы')}</option>
        </select>
        <label htmlFor="own-content-review">{t('Код с первого устройства (для второго устройства)')}</label>
        <textarea id="own-content-review" value={contentReview} maxLength={2400} disabled={working}
          onChange={event => { setContentReview(event.target.value); setContentCode(''); }}/>
        <Button type="button" variant="quiet" disabled={working || contentPeerId.length !== 64}
          onClick={() => void signContent()}>{t(contentReview ? 'Подтвердить код переноса' : 'Создать код переноса')}</Button>
        {contentCode && <>
          <label htmlFor="own-content-code">{t('Код категории для второго устройства')}</label>
          <textarea id="own-content-code" readOnly value={contentCode} onFocus={event => event.currentTarget.select()}/>
        </>}
        {contentCategory === 'text-history' && contentPeerId && checkText && queueText && <div className="form-fields">
          <Button type="button" variant="quiet" disabled={working}
            onClick={() => void checkTextConsent()}>{t('Проверить согласие на текстовую историю')}</Button>
          {textDigest && <div className="modal-actions">
            <Button type="button" disabled={working} onClick={() => void queueHistory('sender')}>
              {t('Передать текст этого диалога')}</Button>
            <Button type="button" disabled={working} onClick={() => void queueHistory('recipient')}>
              {t('Принять текст этого диалога')}</Button>
          </div>}
        </div>}
        {contentCategory === 'thumbnail' && contentPeerId && checkPreview && queuePreview && <div className="form-fields">
          <Button type="button" variant="quiet" disabled={working}
            onClick={() => void checkThumbnailConsent()}>{t('Проверить согласие на миниатюры')}</Button>
          {previewDigest && <>
            <Button type="button" disabled={working} onClick={() => void queueThumbnail('recipient', null)}>
              {t('Принять одну миниатюру, выбранную на другом устройстве')}</Button>
            {readHistory && <Button type="button" variant="quiet" disabled={working}
              onClick={() => void loadPreviews(null)}>{t('Показать доступные миниатюры')}</Button>}
            {previewRows.length > 0 && <ul className="form-fields">{previewRows.map(row => <li key={row.messageId}>
              <p><bdi>{row.attachment?.name || row.messageId.slice(0, 12)}</bdi></p>
              <Button type="button" disabled={working} onClick={() => void queueThumbnail('sender', row.messageId)}>
                {t('Передать эту миниатюру')}</Button>
            </li>)}</ul>}
            {previewCursor && <Button type="button" variant="quiet" disabled={working}
              onClick={() => void loadPreviews(previewCursor)}>{t('Показать более ранние сообщения')}</Button>}
          </>}
        </div>}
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
