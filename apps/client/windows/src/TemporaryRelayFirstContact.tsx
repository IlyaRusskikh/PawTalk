import { useEffect, useLayoutEffect, useRef, useState, type FormEvent } from 'react';
import { t, useLanguage } from './i18n';
import { Button } from './ui/Button';
import type { ServerRecord } from './membership';
import { TemporaryRelayOwnDeviceSync } from './TemporaryRelayOwnDeviceSync';
import { TemporaryRelayPostAccept } from './TemporaryRelayPostAccept';

export function TemporaryRelayEnrollment({ serverId, address, name, friendsAvailable }:
  Pick<ServerRecord, 'serverId' | 'address' | 'name'> & { friendsAvailable: boolean }) {
  const [status, setStatus] = useState<'idle' | 'working' | 'roster-ready' | 'roster-pending' | 'unavailable'>('idle');
  const [canStartFirstContact, setCanStartFirstContact] = useState(false);
  const preview = window.desktop?.friendsRelayLocalEnrollmentPreview;
  const apply = window.desktop?.friendsRelayLocalEnrollmentApply;
  const localAddress = /^pawtalk:\/\/(?:10\.\d{1,3}\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)\d{1,3}\.\d{1,3}:\d+\//.test(address);
  if (!preview || !apply || !localAddress) return null;

  async function enroll() {
    if (!preview || !apply || status === 'working') return;
    setStatus('working');
    setCanStartFirstContact(false);
    try {
      const request = await preview(serverId);
      if (request.status !== 'ready') {
        setStatus('unavailable');
        return;
      }
      const result = await apply(request.token);
      if (result.status === 'admitted' || result.status === 'already-admitted') {
        setStatus('roster-ready');
        setCanStartFirstContact(result.canStartFirstContact === true);
      }
      else if (result.status === 'cancelled') setStatus('idle');
      else setStatus(result.status);
    } catch {
      setStatus('unavailable');
    }
  }

  return <div className="form-fields">
    <div>
      <Button type="button" disabled={status === 'working'} onClick={() => void enroll()}>
        {t('Подключить временный Relay')}
      </Button>
      {status === 'roster-ready' && <p role="status">{t('Допуск получен, реестр устройств подтверждён.')}</p>}
      {status === 'roster-pending' && <p role="status">{t('Допуск получен. Актуальность реестра устройств пока не подтверждена.')}</p>}
      {status === 'unavailable' && <p role="status">{t('Временный Relay недоступен для этой комнаты.')}</p>}
    </div>
    {status === 'roster-ready' && friendsAvailable && canStartFirstContact && <TemporaryRelayFirstContact serverId={serverId}/>}
    {status === 'roster-ready' && friendsAvailable && <TemporaryRelayPostAccept serverId={serverId}/>}
    {friendsAvailable && <TemporaryRelayOwnDeviceSync serverId={serverId} name={name}/>}
  </div>;
}

type Desktop = NonNullable<Window['desktop']>;
type Page = Extract<Awaited<ReturnType<NonNullable<Desktop['listTemporaryFriendsInvites']>>>, { status: 'ready' }>;
type Invitation = Extract<Awaited<ReturnType<NonNullable<Desktop['issueTemporaryFriendsInvite']>>>, { status: 'issued' }>;
type Request = Extract<Awaited<ReturnType<NonNullable<Desktop['previewTemporaryFriendsFirstContact']>>>, { status: 'ready' }>;
const roomRequestMessages = {
  'invalid-card': 'Карточка контакта недействительна.',
  'card-expired': 'Срок действия карточки контакта истёк. Попросите новую карточку.',
  'invalid-code': 'Недействительный код приглашения в друзья.',
  expired: 'Срок действия запроса истёк. Проверьте карточку и код.',
  cancelled: 'Запрос в друзья отменён.',
  queued: 'Запрос в друзья добавлен в очередь.',
  unavailable: 'Не удалось подготовить или поставить запрос в очередь. Попробуйте ещё раз.',
} as const;
const cardTextLimit = 'pawtalk-friends:v1:'.length + Math.ceil(8192 * 4 / 3) + 32;

function TemporaryRelayFirstContact({ serverId }: { serverId: string }) {
  const { issueTemporaryFriendsInvite: issue, listTemporaryFriendsInvites: list, revokeTemporaryFriendsInvite: revoke,
    previewTemporaryFriendsFirstContact: preview, queueFriendsFirstContact: queue, onFriendsHistoryCleared } = window.desktop ?? {};
  const language = useLanguage();
  const [invitation, setInvitation] = useState<Invitation>();
  const [inviteMessage, setInviteMessage] = useState('');
  const [page, setPage] = useState<Page>();
  const [pageCursor, setPageCursor] = useState<string | null>(null);
  const [listError, setListError] = useState(false);
  const [confirmRevoke, setConfirmRevoke] = useState<string>();
  const [request, setRequest] = useState<Request>();
  const [requestMessage, setRequestMessage] = useState<keyof typeof roomRequestMessages>();
  const [busy, setBusy] = useState(false);
  const cardField = useRef<HTMLTextAreaElement>(null);
  const codeField = useRef<HTMLInputElement>(null);
  const privacyVersion = useRef(0);
  const mounted = useRef(false);
  const pending = useRef(false);

  function clearRequestFields() {
    if (cardField.current) cardField.current.value = '';
    if (codeField.current) codeField.current.value = '';
  }

  useLayoutEffect(() => {
    mounted.current = true;
    function clear() {
      privacyVersion.current++;
      clearRequestFields();
      setInvitation(undefined);
      setInviteMessage('');
      setPage(undefined);
      setPageCursor(null);
      setListError(false);
      setConfirmRevoke(undefined);
      setRequest(undefined);
      setRequestMessage(undefined);
    }
    function visibilityChanged() { if (document.hidden) clear(); }
    const unsubscribe = onFriendsHistoryCleared?.(clear);
    window.addEventListener('blur', clear);
    document.addEventListener('visibilitychange', visibilityChanged);
    return () => {
      mounted.current = false;
      privacyVersion.current++;
      clearRequestFields();
      unsubscribe?.();
      window.removeEventListener('blur', clear);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [onFriendsHistoryCleared, serverId]);

  useEffect(() => {
    if (!invitation) return;
    const timer = setTimeout(() => {
      setInvitation(undefined);
      setInviteMessage('Срок действия приглашения истёк.');
    }, Math.max(0, invitation.expiresAtMs - Date.now()));
    return () => clearTimeout(timer);
  }, [invitation]);

  if (!issue || !list || !revoke || !preview || !queue) return null;

  function foreground() {
    return mounted.current && !document.hidden && document.hasFocus();
  }

  async function perform(work: (current: () => boolean) => Promise<void>) {
    if (pending.current || !foreground()) return;
    const version = privacyVersion.current;
    pending.current = true;
    setBusy(true);
    try { await work(() => privacyVersion.current === version && foreground()); }
    finally {
      pending.current = false;
      if (mounted.current) setBusy(false);
    }
  }

  async function readPage(cursor: string | null, current: () => boolean) {
    if (!list) return;
    setPageCursor(cursor);
    setPage(undefined);
    setListError(false);
    setConfirmRevoke(undefined);
    const result = await list(serverId, cursor).catch(() => ({ status: 'unavailable' as const }));
    if (!current()) return;
    if (result.status === 'ready') setPage(result);
    else setListError(true);
  }

  function issueInvite() {
    return perform(async current => {
      setInvitation(undefined);
      setInviteMessage('');
      const result = await issue?.(serverId).catch(() => ({ status: 'unavailable' as const }));
      if (!current()) return;
      if (result?.status === 'issued') {
        if (result.expiresAtMs > Date.now()) {
          setInvitation(result);
          setInviteMessage('Приглашение выпущено.');
        } else setInviteMessage('Срок действия приглашения истёк.');
      } else if (result?.status === 'indeterminate') {
        setInviteMessage('Не удалось подтвердить выпуск. Проверьте историю приглашений.');
      } else if (result?.status !== 'cancelled') {
        setInviteMessage('Не удалось выпустить приглашение.');
      }
      if (page) await readPage(null, current);
    });
  }

  function revokeInvite(codeId: string) {
    if (confirmRevoke !== codeId) return;
    return perform(async current => {
      setInvitation(undefined);
      setInviteMessage('');
      setConfirmRevoke(undefined);
      const result = await revoke?.(serverId, codeId).catch(() => ({ status: 'unavailable' as const }));
      if (!current()) return;
      if (result?.status === 'revoked') setInviteMessage('Приглашение отозвано.');
      else if (result?.status === 'indeterminate') setInviteMessage('Не удалось подтвердить отзыв. Проверьте историю приглашений.');
      else if (result?.status !== 'cancelled') setInviteMessage('Не удалось отозвать приглашение.');
      await readPage(null, current);
    });
  }

  function checkRequest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    return perform(async current => {
      setRequest(undefined);
      const card = cardField.current?.value.trim();
      const code = codeField.current?.value.trim();
      if (!card || card.length > cardTextLimit) { setRequestMessage('invalid-card'); return; }
      if (!code || !/^[A-Za-z0-9_-]{43}$/.test(code)) { setRequestMessage('invalid-code'); return; }
      clearRequestFields();
      setRequestMessage(undefined);
      const result = await preview?.(serverId, card, code).catch(() => ({ status: 'unavailable' as const }));
      if (!current()) return;
      if (result?.status === 'ready' && result.serverId === serverId) setRequest(result);
      else if (result?.status === 'invalid-card' || result?.status === 'card-expired' || result?.status === 'invalid-code') {
        setRequestMessage(result.status);
      } else setRequestMessage('unavailable');
    });
  }

  function sendRequest() {
    if (!request) return;
    return perform(async current => {
      setRequest(undefined);
      const result = await queue?.(request.token).catch(() => ({ status: 'unavailable' as const }));
      if (!current()) return;
      if (result?.status === 'queued' || result?.status === 'cancelled' || result?.status === 'expired') setRequestMessage(result.status);
      else setRequestMessage('unavailable');
    });
  }

  const date = (at: number) => new Date(at).toLocaleString(language);
  const clearPreview = () => { setRequest(undefined); setRequestMessage(undefined); };
  return <div className="form-fields" aria-busy={busy}>
    <fieldset className="form-fields">
      <legend>{t('Приглашения в друзья для этой комнаты')}</legend>
      <div className="modal-actions">
        <Button type="button" disabled={busy} onClick={() => void issueInvite()}>{t('Выпустить приглашение')}</Button>
        <Button type="button" disabled={busy} onClick={() => void perform(current => readPage(null, current))}>
          {t('История приглашений')}
        </Button>
      </div>
      {inviteMessage && <p role="status">{t(inviteMessage)}</p>}
      {invitation && <>
        <p>{t('Чтобы скопировать код или карточку, выберите поле и нажмите Ctrl+C.')}</p>
        <label>{t('Код приглашения в друзья')}
          <input readOnly autoComplete="off" spellCheck={false} value={invitation.friendCode} onFocus={event => event.currentTarget.select()}/>
        </label>
        <label>{t('Карточка для приглашения')}
          <textarea readOnly rows={3} spellCheck={false} value={invitation.cardText} onFocus={event => event.currentTarget.select()}/>
        </label>
        <p>{t('Действует до')} <time dateTime={new Date(invitation.expiresAtMs).toISOString()}>{date(invitation.expiresAtMs)}</time></p>
      </>}
      {listError && <p role="alert">{t('Не удалось загрузить историю приглашений.')}</p>}
      {listError && <Button type="button" disabled={busy}
        onClick={() => void perform(current => readPage(null, current))}>{t('Повторить')}</Button>}
      {page?.codes.length === 0 && <p role="status">{t('Нет приглашений.')}</p>}
      {!!page?.codes.length && <ul>{page.codes.map(invite => <li key={invite.codeId}>
        <p>{t('Приглашение выпущено {0}', date(invite.createdAtMs))}. {t('Действует до')} {date(invite.expiresAtMs)}</p>
        {confirmRevoke === invite.codeId ? <div className="modal-actions">
          <Button type="button" disabled={busy} onClick={() => setConfirmRevoke(undefined)}>{t('Отмена')}</Button>
          <Button type="button" variant="danger" disabled={busy}
            onClick={() => void revokeInvite(invite.codeId)}>{t('Подтвердить отзыв')}</Button>
        </div> : <Button type="button" disabled={busy} onClick={() => setConfirmRevoke(invite.codeId)}>{t('Отозвать')}</Button>}
      </li>)}</ul>}
      {page && (page.nextCursor || pageCursor !== null) && <div className="modal-actions">
        {pageCursor !== null && <Button type="button" disabled={busy}
          onClick={() => void perform(current => readPage(null, current))}>{t('К началу истории')}</Button>}
        {page?.nextCursor && <Button type="button" disabled={busy} onClick={() => void perform(current => readPage(page.nextCursor, current))}>
          {t('Следующая страница приглашений')}
        </Button>}
      </div>}
    </fieldset>
    <form className="form-fields" onSubmit={checkRequest}>
      <fieldset className="form-fields" disabled={busy}>
        <legend>{t('Запрос в друзья через эту комнату')}</legend>
        <label>{t('Карточка контакта')}
          <textarea ref={cardField} rows={3} autoComplete="off" maxLength={cardTextLimit} spellCheck={false} onChange={clearPreview}/>
        </label>
        <label>{t('Код приглашения в друзья')}
          <input ref={codeField} type="password" autoComplete="off" maxLength={43} spellCheck={false} onChange={clearPreview}/>
        </label>
        <div className="modal-actions">
          <Button type="submit">{t('Проверить карточку и код')}</Button>
        </div>
        {request && <>
          <p>{t('ID профиля')} <bdi>{request.peerProfileId}</bdi></p>
          <div className="modal-actions">
            <Button type="button" variant="primary" onClick={() => void sendRequest()}>{t('Отправить запрос в друзья')}</Button>
          </div>
        </>}
        {requestMessage && <p role="status">{t(roomRequestMessages[requestMessage])}</p>}
      </fieldset>
    </form>
  </div>;
}
