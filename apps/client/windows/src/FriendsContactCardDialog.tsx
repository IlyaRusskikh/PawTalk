import { useEffect, useLayoutEffect, useRef, useState, type FormEvent } from 'react';
import { t, useLanguage } from './i18n';
import { Modal } from './Modal';
import { Button } from './ui/Button';

const cardTextLimit = 'pawtalk-friends:v1:'.length + Math.ceil(8192 * 4 / 3) + 32;

export type FriendsRelayChoiceAccess = {
  preview(text: string): Promise<FriendsRelayChoicePreview>;
  revoke(peerId: string): Promise<FriendsRelayChoicePreview>;
  apply(token: string): Promise<FriendsRelayChoiceResult>;
  enrollment?: {
    preview(peerProfileId: string): Promise<FriendsRelayEnrollmentPreview>;
    apply(token: string): Promise<FriendsRelayEnrollmentResult>;
  };
};

type Desktop = NonNullable<Window['desktop']>;
export type FriendsFirstContactAccess = {
  preview: NonNullable<Desktop['previewFriendsFirstContact']>;
  queue: NonNullable<Desktop['queueFriendsFirstContact']>;
};

const friendCodePattern = /^[A-Za-z0-9_-]{43}$/;
type FirstContactCandidate = Extract<Awaited<ReturnType<FriendsFirstContactAccess['preview']>>, { status: 'ready' }>;
type FirstContactSource = { text: string; peerProfileId: string; routes: FriendsRelayChoice['route'][] };
const firstContactMessages = {
  'selection-required': 'Выберите Relay для контакта и повторите проверку кода.',
  'invalid-card': 'Карточка контакта недействительна.',
  'card-expired': 'Срок действия карточки контакта истёк. Попросите новую карточку.',
  'invalid-code': 'Недействительный код приглашения в друзья.',
  unavailable: 'Не удалось подготовить или поставить запрос в очередь. Попробуйте ещё раз.',
  expired: 'Срок действия запроса истёк. Проверьте карточку и код.',
  cancelled: 'Запрос в друзья отменён.',
  queued: 'Запрос в друзья добавлен в очередь.',
} as const;

export function sameRelayRoute(left: FriendsRelayChoice['route'], right: FriendsRelayChoice['route']) {
  return left.origin === right.origin && left.relayId === right.relayId && left.generationId === right.generationId &&
    left.tlsFingerprint === right.tlsFingerprint;
}

const enrollmentMessages = {
  admitted: 'Допуск к Relay получен.',
  'roster-pending': 'Допуск к Relay получен. Актуальность реестра устройств пока не подтверждена.',
  'already-admitted': 'Допуск к Relay уже есть.',
  cancelled: 'Запрос допуска отменён.',
  unavailable: 'Не удалось получить допуск к Relay.',
} as const;

export function FriendsContactCardVerifier({ inspect, relayChoices, firstContact, onClear, onClose }: {
  inspect(text: string): Promise<FriendsContactCardPreview>;
  relayChoices?: FriendsRelayChoiceAccess;
  firstContact?: FriendsFirstContactAccess;
  onClear?(callback: () => void): () => void;
  onClose?(): void;
}) {
  const [text, setText] = useState('');
  const [checking, setChecking] = useState(false);
  const [relayBusy, setRelayBusy] = useState(false);
  const [preview, setPreview] = useState<FriendsContactCardPreview | { status: 'unavailable' | 'too-long' }>();
  const [relayPeerId, setRelayPeerId] = useState('');
  const [relayPreview, setRelayPreview] = useState<{ action: 'select' | 'revoke'; result: FriendsRelayChoicePreview }>();
  const [relayResult, setRelayResult] = useState<FriendsRelayChoiceResult>();
  const [enrollment, setEnrollment] = useState<FriendsRelayChoice>();
  const [enrollmentResult, setEnrollmentResult] = useState<FriendsRelayEnrollmentResult>();
  const [enrolling, setEnrolling] = useState(false);
  const [requestSource, setRequestSource] = useState<FirstContactSource>();
  const [requestCandidate, setRequestCandidate] = useState<FirstContactCandidate>();
  const [requestStatus, setRequestStatus] = useState<keyof typeof firstContactMessages>();
  const [requestBusy, setRequestBusy] = useState<'preview' | 'queue'>();
  const [codeReady, setCodeReady] = useState(false);
  const generation = useRef(0);
  const pending = useRef(false);
  const field = useRef<HTMLTextAreaElement>(null);
  const codeField = useRef<HTMLInputElement>(null);
  const modal = Boolean(onClose);

  function clearCode() {
    if (codeField.current) codeField.current.value = '';
    setCodeReady(false);
  }

  function clearRequestDraft() {
    clearCode();
    setRequestCandidate(undefined);
    setRequestStatus(undefined);
    setRequestBusy(undefined);
  }

  function clear() {
    generation.current++;
    pending.current = false;
    setChecking(false);
    setRelayBusy(false);
    setText('');
    setPreview(undefined);
    setRelayPeerId('');
    setRelayPreview(undefined);
    setRelayResult(undefined);
    setEnrollment(undefined);
    setEnrollmentResult(undefined);
    setEnrolling(false);
    setRequestSource(undefined);
    clearRequestDraft();
  }

  useLayoutEffect(() => {
    function visibilityChanged() {
      if (document.hidden) clear();
    }
    const unsubscribe = onClear?.(clear);
    window.addEventListener('blur', clear);
    document.addEventListener('visibilitychange', visibilityChanged);
    return () => {
      generation.current++;
      if (codeField.current) codeField.current.value = '';
      unsubscribe?.();
      window.removeEventListener('blur', clear);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [onClear]);

  useEffect(() => {
    if (modal) field.current?.focus();
  }, [modal]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending.current || document.hidden || !document.hasFocus() || !text.trim() || text.length > cardTextLimit) return;
    const current = generation.current;
    const isCurrent = () => generation.current === current && !document.hidden && document.hasFocus();
    pending.current = true;
    setChecking(true);
    setPreview(undefined);
    setRelayPreview(undefined);
    setRelayResult(undefined);
    setEnrollment(undefined);
    setEnrollmentResult(undefined);
    setRequestSource(undefined);
    clearRequestDraft();
    try {
      const result = await inspect(text);
      if (!isCurrent()) return;
      setPreview(result);
      if (result.status === 'verified-card') {
        setText('');
        setRelayPeerId(result.profileId);
        if (relayChoices) {
          const routes = await relayChoices.preview(text).catch(() => ({ status: 'unavailable' as const }));
          if (isCurrent()) {
            setRelayPreview({ action: 'select', result: routes });
            if (firstContact && result.canQueueFirstContact && routes.status === 'ready' &&
                routes.peerProfileId === result.profileId && routes.choices.length > 0) {
              setRequestSource({ text, peerProfileId: result.profileId, routes: routes.choices.map(choice => choice.route) });
            }
          }
        }
      }
    } catch {
      if (isCurrent()) setPreview({ status: 'unavailable' });
    } finally {
      if (generation.current === current) {
        pending.current = false;
        setChecking(false);
      }
    }
  }

  async function reviewEnrollment(peerProfileId: string, route: FriendsRelayChoice['route'], isCurrent: () => boolean) {
    if (!relayChoices?.enrollment || !isCurrent()) return;
    try {
      const result = await relayChoices.enrollment.preview(peerProfileId);
      if (isCurrent() && result.status === 'ready' && sameRelayRoute(route, result.route)) {
        setEnrollment({ token: result.token, route });
      }
    } catch { /* The current selection remains available for revocation. */ }
  }

  async function relayAction(action: 'revoke' | 'apply', value: string) {
    if (!relayChoices || pending.current || document.hidden || !document.hasFocus()) return;
    const current = generation.current;
    const isCurrent = () => generation.current === current && !document.hidden && document.hasFocus();
    pending.current = true;
    setChecking(true);
    setRelayBusy(true);
    clearRequestDraft();
    const candidate = relayPreview?.result.status === 'ready' ? relayPreview.result : undefined;
    setRelayPreview(undefined);
    setRelayResult(undefined);
    setEnrollment(undefined);
    setEnrollmentResult(undefined);
    try {
      if (action === 'revoke') {
        const result = await relayChoices.revoke(value);
        if (!isCurrent()) return;
        setRelayPreview({ action, result });
        if (result.status === 'ready' && result.peerProfileId === value && result.choices.length === 1) {
          await reviewEnrollment(value, result.choices[0].route, isCurrent);
        }
      } else {
        const result = await relayChoices.apply(value);
        if (!isCurrent()) return;
        setRelayResult(result);
        if (relayPreview?.action === 'select' && candidate && ['selected', 'unchanged'].includes(result.status)) {
          const chosen = candidate.choices.find(choice => choice.token === value);
          if (chosen) await reviewEnrollment(candidate.peerProfileId, chosen.route, isCurrent);
        }
      }
    } catch {
      if (isCurrent()) setRelayResult({ status: 'unavailable' });
    } finally {
      if (generation.current === current) {
        pending.current = false;
        setChecking(false);
        setRelayBusy(false);
      }
    }
  }

  async function applyEnrollment() {
    if (!enrollment || !relayChoices?.enrollment || pending.current || document.hidden || !document.hasFocus()) return;
    const current = generation.current;
    const isCurrent = () => generation.current === current && !document.hidden && document.hasFocus();
    pending.current = true;
    setChecking(true);
    setRelayBusy(true);
    setEnrolling(true);
    setEnrollmentResult(undefined);
    try {
      const result = await relayChoices.enrollment.apply(enrollment.token);
      if (isCurrent()) setEnrollmentResult({ status: Object.hasOwn(enrollmentMessages, result.status) ? result.status : 'unavailable' });
    } catch {
      if (isCurrent()) setEnrollmentResult({ status: 'unavailable' });
    } finally {
      if (generation.current === current) {
        pending.current = false;
        setChecking(false);
        setRelayBusy(false);
        setEnrolling(false);
        setEnrollment(undefined);
      }
    }
  }

  async function requestAction(action: 'preview' | 'queue') {
    if (!firstContact || !requestSource || pending.current || document.hidden || !document.hasFocus()) return;
    const current = generation.current;
    const isCurrent = () => generation.current === current && !document.hidden && document.hasFocus();
    const friendCode = action === 'preview' ? codeField.current?.value : undefined;
    const token = action === 'queue' ? requestCandidate?.token : undefined;
    if (action === 'preview' ? !friendCode || !friendCodePattern.test(friendCode) || requestCandidate : !token) return;
    pending.current = true;
    setChecking(true);
    setRequestBusy(action);
    setRequestStatus(undefined);
    setRequestCandidate(undefined);
    clearCode();
    try {
      if (action === 'preview' && friendCode) {
        const result = await firstContact.preview(requestSource.text, friendCode);
        if (!isCurrent()) return;
        if (result.status === 'ready') {
          if (result.peerProfileId === requestSource.peerProfileId &&
              requestSource.routes.some(route => sameRelayRoute(route, result.route))) setRequestCandidate(result);
          else setRequestStatus('unavailable');
        } else if (result.status === 'none') setRequestSource(undefined);
        else setRequestStatus(result.status);
      } else if (token) {
        const result = await firstContact.queue(token);
        if (!isCurrent()) return;
        if (result.status === 'locked') clear();
        else setRequestStatus(result.status);
      }
    } catch {
      if (isCurrent()) setRequestStatus('unavailable');
    } finally {
      if (generation.current === current) {
        pending.current = false;
        setChecking(false);
        setRequestBusy(undefined);
      }
    }
  }

  const error = preview?.status === 'invalid-card' ? t('Карточка контакта недействительна.') :
    preview?.status === 'card-expired' ? t('Срок действия карточки контакта истёк. Попросите новую карточку.') :
    preview?.status === 'too-long' ? t('Карточка контакта слишком длинная.') :
    preview?.status === 'unavailable' ? t('Не удалось проверить карточку контакта. Попробуйте ещё раз.') : undefined;

  const candidates = relayPreview?.result.status === 'ready' ? relayPreview.result.choices : [];
  const verifyButton = <Button variant="primary" type="submit" disabled={checking || !text.trim()}>{t('Проверить')}</Button>;
  const form = <form className="friends-contact-card-verification" onSubmit={submit}>
    <div className="form-fields">
      {!modal && error && <p className="text-error" role="alert">{error}</p>}
      <label>{t('Карточка контакта')}
        <textarea ref={field} rows={3} required placeholder={t('Вставьте карточку контакта')} value={text}
          autoComplete="off" spellCheck={false} readOnly={checking} onChange={event => {
            const value = event.target.value;
            const tooLong = value.length > cardTextLimit;
            // Never submit a truncated prefix of an oversized card.
            setText(tooLong ? '' : value);
            setPreview(tooLong ? { status: 'too-long' } : undefined);
            setRelayPreview(undefined);
            setRelayResult(undefined);
            setEnrollment(undefined);
            setEnrollmentResult(undefined);
            setRequestSource(undefined);
            clearRequestDraft();
          }}/>
      </label>
      {checking && !relayBusy && !requestBusy && <p role="status">{t('Проверяем подпись карточки…')}</p>}
      {preview?.status === 'verified-card' && <>
        <p role="status">{t('Подпись карточки действительна. Сверьте ID профиля с владельцем по другому каналу связи.')}</p>
        <p>{t('Для отправки запроса в друзья нужен отдельный код приглашения.')}</p>
        <label>{t('ID профиля')}
          <input readOnly value={preview.profileId} onFocus={event => event.currentTarget.select()}/>
        </label>
      </>}
      {relayPreview && candidates.length > 0 && <fieldset>
        <legend>{relayPreview.action === 'revoke' ? t('Выбранный Relay') : t('Маршруты Relay из карточки')}</legend>
        {candidates.map(({ token, route }) => <details key={token} open={candidates.length === 1 ? true : undefined}>
          <summary>{route.origin}</summary>
          <div className="form-fields">
            <label>{t('ID Relay')}<input readOnly value={route.relayId}/></label>
            <label>{t('Поколение Relay')}<input readOnly value={route.generationId}/></label>
            <label>{t('Отпечаток TLS')}<input readOnly value={route.tlsFingerprint}/></label>
            <Button type="button" disabled={checking} onClick={() => void relayAction('apply', token)}>
              {relayPreview.action === 'revoke' ? t('Отозвать выбор Relay') : t('Выбрать Relay')}
            </Button>
          </div>
        </details>)}
      </fieldset>}
      {relayPreview?.action === 'revoke' && relayPreview.result.status === 'none' &&
        <p role="status">{t('Для этого контакта Relay не выбран.')}</p>}
      {relayResult?.status === 'selected' && <p role="status">{t('Выбор Relay сохранён.')}</p>}
      {relayResult?.status === 'revoked' && <p role="status">{t('Выбор Relay отозван.')}</p>}
      {enrollment && <div className="form-fields">
        {relayPreview?.action !== 'revoke' && <span>{enrollment.route.origin}</span>}
        <Button type="button" disabled={checking} onClick={() => void applyEnrollment()}>
          {t('Запросить допуск к Relay')}
        </Button>
      </div>}
      {enrolling && <p role="status">{t('Запрашиваем допуск к Relay…')}</p>}
      {enrollmentResult && <p className={enrollmentResult.status === 'unavailable' ? 'text-error' : undefined}
        role={enrollmentResult.status === 'unavailable' ? 'alert' : 'status'}>{t(enrollmentMessages[enrollmentResult.status])}</p>}
      {(relayResult?.status === 'unavailable' || relayPreview?.result.status === 'unavailable') &&
        <p className="text-error" role="alert">{t('Не удалось открыть или изменить выбор Relay.')}</p>}
      {firstContact && requestSource && preview?.status === 'verified-card' && <fieldset aria-busy={!!requestBusy}>
        <legend>{t('Запрос в друзья')}</legend>
        <div className="form-fields">
          {requestCandidate ? <>
            <p>{t('Relay для запроса')} <bdi>{requestCandidate.route.origin}</bdi></p>
            <Button type="button" disabled={checking} onClick={() => void requestAction('queue')}>
              {t('Подтвердить отправку запроса')}
            </Button>
            <Button type="button" disabled={checking} onClick={clearRequestDraft}>{t('Отмена')}</Button>
          </> : !['queued', 'invalid-card', 'card-expired'].includes(requestStatus ?? '') && <>
            <label>{t('Код приглашения в друзья')}
              <input ref={codeField} type="password" autoComplete="off" spellCheck={false} readOnly={checking}
                onChange={event => {
                  if (event.currentTarget.value.length > 43) event.currentTarget.value = '';
                  setCodeReady(friendCodePattern.test(event.currentTarget.value));
                  setRequestStatus(undefined);
                }} onKeyDown={event => {
                  if (event.key === 'Enter') { event.preventDefault(); void requestAction('preview'); }
                }}/>
            </label>
            <Button type="button" disabled={checking || !codeReady} onClick={() => void requestAction('preview')}>
              {t('Проверить код приглашения')}
            </Button>
          </>}
          {requestBusy && <p role="status">{t(requestBusy === 'preview' ? 'Проверяем код приглашения…' : 'Подтверждаем запрос в друзья…')}</p>}
          {requestStatus && <p role={['queued', 'cancelled'].includes(requestStatus) ? 'status' : 'alert'}
            className={['queued', 'cancelled'].includes(requestStatus) ? undefined : 'text-error'}>{t(firstContactMessages[requestStatus])}</p>}
        </div>
      </fieldset>}
      {!modal && verifyButton}
      {relayChoices && <details>
        <summary>{t('Управление выбранным Relay')}</summary>
        <div className="form-fields">
          <label>{t('ID профиля контакта')}
            <input autoComplete="off" spellCheck={false} readOnly={checking} maxLength={64} value={relayPeerId} onChange={event => {
              setRelayPeerId(event.target.value);
              setRelayPreview(undefined);
              setRelayResult(undefined);
              setEnrollment(undefined);
              setEnrollmentResult(undefined);
            }}/>
          </label>
          <Button type="button" disabled={checking || !/^[a-f0-9]{64}$/.test(relayPeerId)}
            onClick={() => void relayAction('revoke', relayPeerId)}>{t('Показать выбранный Relay')}</Button>
        </div>
      </details>}
    </div>
    {onClose && <div className="modal-actions">
      <Button type="button" onClick={onClose}>{t('Закрыть')}</Button>
      {verifyButton}
    </div>}
  </form>;
  return onClose ? <Modal title={t('Проверить карточку контакта')} error={error} onClose={onClose}>{form}</Modal> : form;
}

export type FriendsOwnInvitationAccess = {
  listRoutes: NonNullable<Desktop['listFriendsOwnInviteRoutes']>;
  listInvites: NonNullable<Desktop['listFriendsOwnInvites']>;
  issue: NonNullable<Desktop['issueFriendsOwnInvite']>;
  revoke: NonNullable<Desktop['revokeFriendsOwnInvite']>;
};

type OwnRoutePage = Extract<Awaited<ReturnType<FriendsOwnInvitationAccess['listRoutes']>>, { status: 'ready' }>;
type OwnInvitationPage = Extract<Awaited<ReturnType<FriendsOwnInvitationAccess['listInvites']>>, { status: 'ready' }>;
type IssuedOwnInvitation = Extract<Awaited<ReturnType<FriendsOwnInvitationAccess['issue']>>, { status: 'issued' }>;
type InviteOutcome = 'issued' | 'issue-unknown' | 'issue-unavailable' | 'revoked' | 'revoke-unknown' | 'revoke-unavailable' | 'expired';
const ownInviteMessages: Record<InviteOutcome, string> = {
  issued: 'Приглашение выпущено.',
  'issue-unknown': 'Не удалось подтвердить выпуск. Проверьте историю приглашений.',
  'issue-unavailable': 'Не удалось выпустить приглашение.',
  revoked: 'Приглашение отозвано.',
  'revoke-unknown': 'Не удалось подтвердить отзыв. Проверьте историю приглашений.',
  'revoke-unavailable': 'Не удалось отозвать приглашение.',
  expired: 'Срок действия приглашения истёк.',
};

function FriendsOwnInvitations({ profileId, access }: { profileId: string; access: FriendsOwnInvitationAccess }) {
  const language = useLanguage();
  const [routes, setRoutes] = useState<OwnRoutePage>();
  const [routePage, setRoutePage] = useState<string | null>(null);
  const [routesError, setRoutesError] = useState(false);
  const [selected, setSelected] = useState<OwnRoutePage['routes'][number]>();
  const [invites, setInvites] = useState<OwnInvitationPage>();
  const [invitePage, setInvitePage] = useState<string | null>(null);
  const [invitesError, setInvitesError] = useState(false);
  const [revealed, setRevealed] = useState<IssuedOwnInvitation>();
  const [confirmRevoke, setConfirmRevoke] = useState<string>();
  const [outcome, setOutcome] = useState<InviteOutcome>();
  const [busy, setBusy] = useState(false);
  const generation = useRef(0);
  const pending = useRef(false);

  useLayoutEffect(() => () => { generation.current++; pending.current = false; }, []);

  function foreground() { return !document.hidden && document.hasFocus(); }

  async function perform(work: (current: () => boolean) => Promise<void>) {
    if (pending.current || !foreground()) return;
    pending.current = true;
    setBusy(true);
    const turn = generation.current;
    try { await work(() => generation.current === turn && foreground()); }
    finally {
      if (generation.current === turn) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  function readRoutes(cursor: string | null) {
    return perform(async current => {
      setRoutes(undefined);
      setRoutesError(false);
      setRoutePage(cursor);
      setSelected(undefined);
      setInvites(undefined);
      setInvitesError(false);
      setConfirmRevoke(undefined);
      setRevealed(undefined);
      setOutcome(undefined);
      const result = await access.listRoutes(profileId, cursor).catch(() => ({ status: 'unavailable' as const }));
      if (!current()) return;
      if (result.status === 'ready') setRoutes(result);
      else setRoutesError(true);
    });
  }

  useEffect(() => { void readRoutes(null); }, [profileId, access.listRoutes]);

  useEffect(() => {
    if (!revealed) return;
    const timer = setTimeout(() => { setRevealed(undefined); setOutcome('expired'); }, Math.max(0, revealed.expiresAtMs - Date.now()));
    return () => clearTimeout(timer);
  }, [revealed]);

  async function readInvites(routeToken: string, cursor: string | null, current: () => boolean) {
    setInvites(undefined);
    setInvitesError(false);
    setInvitePage(cursor);
    setConfirmRevoke(undefined);
    const result = await access.listInvites(routeToken, cursor).catch(() => ({ status: 'unavailable' as const }));
    if (!current()) return;
    if (result.status === 'ready') setInvites(result);
    else setInvitesError(true);
  }

  function selectRoute(choice: OwnRoutePage['routes'][number]) {
    if (selected?.token === choice.token) return;
    return perform(async current => {
      setSelected(choice);
      setRevealed(undefined);
      setOutcome(undefined);
      await readInvites(choice.token, null, current);
    });
  }

  function changeInvite(action: 'issue' | 'revoke', inviteToken?: string) {
    if (!selected || !invites || (action === 'revoke' && (!inviteToken || inviteToken !== confirmRevoke))) return;
    return perform(async current => {
      setRevealed(undefined);
      setConfirmRevoke(undefined);
      setOutcome(undefined);
      if (action === 'issue') {
        const result = await access.issue(selected.token).catch(() => ({ status: 'unavailable' as const }));
        if (!current()) return;
        switch (result.status) {
          case 'issued':
            if (result.expiresAtMs > Date.now()) { setRevealed(result); setOutcome('issued'); }
            else setOutcome('expired');
            break;
          case 'indeterminate': setOutcome('issue-unknown'); break;
          default: setOutcome('issue-unavailable'); break;
        }
      } else if (inviteToken) {
        const result = await access.revoke(inviteToken).catch(() => ({ status: 'unavailable' as const }));
        if (!current()) return;
        setOutcome(result.status === 'revoked' ? 'revoked' : result.status === 'indeterminate' ? 'revoke-unknown' : 'revoke-unavailable');
      }
      await readInvites(selected.token, null, current);
    });
  }

  const showDate = (at: number) => new Date(at).toLocaleString(language);
  const requestInvites = (cursor: string | null) => selected && perform(current => readInvites(selected.token, cursor, current));
  return <fieldset aria-busy={busy}>
    <legend>{t('Приглашения в друзья')}</legend>
    <div className="form-fields">
      {routesError && <p role="alert" className="text-error">{t('Не удалось загрузить Relay для приглашений.')}</p>}
      {routesError && <Button type="button" disabled={busy} onClick={() => void readRoutes(routePage)}>{t('Повторить')}</Button>}
      {routes && !routes.routes.length && <p role="status">{t('На этой странице нет Relay с действующим допуском.')}</p>}
      {!!routes?.routes.length && !selected && <p>{t('Выберите Relay для приглашения.')}</p>}
      {routes?.routes.map(choice => <div key={choice.token}>
        <Button type="button" aria-pressed={selected?.token === choice.token} aria-disabled={busy || undefined}
          onClick={() => void selectRoute(choice)}><bdi>{choice.route.origin}</bdi></Button>
        <details><summary>{t('Сведения о Relay')}</summary>
          <div>{t('ID Relay')} <bdi>{choice.route.relayId}</bdi></div>
          <div>{t('Поколение Relay')} <bdi>{choice.route.generationId}</bdi></div>
          <div>{t('Отпечаток TLS')} <bdi>{choice.route.tlsFingerprint}</bdi></div>
        </details>
      </div>)}
      {(routes?.nextCursor || routePage !== null) && <div className="modal-actions">
        {routePage !== null && <Button type="button" disabled={busy} onClick={() => void readRoutes(null)}>{t('К началу списка Relay')}</Button>}
        {routes?.nextCursor && <Button type="button" disabled={busy} onClick={() => void readRoutes(routes.nextCursor)}>{t('Следующая страница Relay')}</Button>}
      </div>}
      {selected && <>
        <Button type="button" aria-disabled={busy || !invites || undefined} onClick={() => void changeInvite('issue')}>{t('Выпустить приглашение')}</Button>
        {outcome && <p role={outcome === 'issued' || outcome === 'revoked' ? 'status' : 'alert'}>{t(ownInviteMessages[outcome])}</p>}
        {revealed && <>
          <p>{t('Чтобы скопировать код или карточку, выберите поле и нажмите Ctrl+C.')}</p>
          <label>{t('Код приглашения в друзья')}
            <input readOnly autoComplete="off" spellCheck={false} value={revealed.friendCode} onFocus={event => event.currentTarget.select()}/>
          </label>
          <label>{t('Карточка для приглашения')}
            <textarea readOnly rows={3} spellCheck={false} value={revealed.cardText} onFocus={event => event.currentTarget.select()}/>
          </label>
          <p>{t('Действует до')} <time dateTime={new Date(revealed.expiresAtMs).toISOString()}>{showDate(revealed.expiresAtMs)}</time></p>
        </>}
        <fieldset>
          <legend>{t('История приглашений')}</legend>
          {invitesError && <p role="alert" className="text-error">{t('Не удалось загрузить историю приглашений.')}</p>}
          {invitesError && <Button type="button" disabled={busy} onClick={() => void requestInvites(invitePage)}>{t('Повторить')}</Button>}
          {invitesError && <Button type="button" disabled={busy} onClick={() => void readRoutes(null)}>{t('Обновить список Relay')}</Button>}
          {invites && !invites.invites.length && <p role="status">{t('Нет приглашений.')}</p>}
          {invites?.invites.length ? <ul>{invites.invites.map(invite => <li key={invite.token}>
            <p>{t(invite.expiresAtMs === null ? 'Попытка выпуска {0}' : 'Приглашение выпущено {0}', showDate(invite.createdAtMs))}. {invite.expiresAtMs === null
              ? t('Срок действия неизвестен.') : <>{t('Действует до')} {showDate(invite.expiresAtMs)}</>}</p>
            {confirmRevoke === invite.token ? <>
              <p role="status">{t('Отозвать это приглашение?')}</p>
              <Button type="button" disabled={busy} onClick={() => setConfirmRevoke(undefined)}>{t('Отмена')}</Button>
              <Button type="button" variant="danger" aria-disabled={busy || undefined}
                onClick={() => void changeInvite('revoke', invite.token)}>{t('Подтвердить отзыв')}</Button>
            </> : <Button type="button" disabled={busy} onClick={() => setConfirmRevoke(invite.token)}>{t('Отозвать')}</Button>}
          </li>)}</ul> : null}
          {(invites?.nextCursor || invitePage !== null) && <div className="modal-actions">
            {invitePage !== null && <Button type="button" disabled={busy} onClick={() => void requestInvites(null)}>{t('К началу истории')}</Button>}
            {invites?.nextCursor && <Button type="button" disabled={busy} onClick={() => void requestInvites(invites.nextCursor)}>{t('Следующая страница приглашений')}</Button>}
          </div>}
        </fieldset>
      </>}
    </div>
  </fieldset>;
}

type OwnCard = { text: string; expiresAtMs: number; inviteCodesAvailable?: true };
type OwnCardView = { status: 'loading' | 'unavailable' | 'expired' } |
  { status: 'ready'; card: OwnCard; copy: 'idle' | 'pending' | 'copied' | 'error' };

export function FriendsOwnContactCard({ profileId, load, copy, ownInvites, onClear, onClose, onPrivacyDismiss }: {
  profileId: string;
  load(profileId: string): Promise<OwnCard>;
  copy(profileId: string, text: string): Promise<void>;
  ownInvites?: FriendsOwnInvitationAccess;
  onClear?(callback: () => void): () => void;
  onClose(): void;
  onPrivacyDismiss(): void;
}) {
  const [view, setView] = useState<OwnCardView>({ status: 'loading' });
  const [attempt, setAttempt] = useState(0);
  const generation = useRef(0);
  const foreground = () => !document.hidden && document.hasFocus();

  useLayoutEffect(() => {
    function dismiss() {
      generation.current++;
      setView({ status: 'loading' });
      onPrivacyDismiss();
    }
    function visibilityChanged() { if (document.hidden) dismiss(); }
    const unsubscribe = onClear?.(dismiss);
    window.addEventListener('blur', dismiss);
    document.addEventListener('visibilitychange', visibilityChanged);
    return () => {
      generation.current++;
      unsubscribe?.();
      window.removeEventListener('blur', dismiss);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [onClear, onPrivacyDismiss]);

  useEffect(() => {
    const current = ++generation.current;
    if (!foreground()) return;
    void load(profileId).then(card => {
      if (generation.current !== current || !foreground()) return;
      setView(card.expiresAtMs > Date.now() ? { status: 'ready', card, copy: 'idle' } : { status: 'expired' });
    }, () => {
      if (generation.current === current && foreground()) setView({ status: 'unavailable' });
    });
    return () => { generation.current++; };
  }, [attempt, load, profileId]);

  const expiresAtMs = view.status === 'ready' ? view.card.expiresAtMs : undefined;
  useEffect(() => {
    if (expiresAtMs === undefined) return;
    const timer = setTimeout(() => setView({ status: 'expired' }), Math.max(0, expiresAtMs - Date.now()));
    return () => clearTimeout(timer);
  }, [expiresAtMs]);

  async function copyCard() {
    if (view.status !== 'ready' || view.copy === 'pending' || !foreground()) return;
    if (Date.now() >= view.card.expiresAtMs) return setView({ status: 'expired' });
    const current = generation.current;
    const { card } = view;
    setView({ ...view, copy: 'pending' });
    let copied = false;
    try { await copy(profileId, card.text); copied = true; } catch { /* Keep the shown card available for retry. */ }
    if (generation.current !== current || !foreground()) return;
    setView(previous => previous.status === 'ready' && previous.card === card
      ? { ...previous, copy: copied ? 'copied' : 'error' } : previous);
  }

  function refreshCard() {
    setView({ status: 'loading' });
    setAttempt(value => value + 1);
  }

  const error = view.status === 'unavailable' ? t('Не удалось открыть карточку контакта.') :
    view.status === 'ready' && view.copy === 'error' ? t('Не удалось скопировать карточку контакта. Попробуйте ещё раз.') : undefined;
  return <Modal title={t('Моя карточка профиля')} className="friends-own-card" onClose={onClose} error={error} footer={<>
    <Button type="button" onClick={onClose}>{t('Закрыть')}</Button>
    {view.status === 'ready' && <Button variant="primary" type="button" disabled={view.copy === 'pending'}
      onClick={() => void copyCard()}>{t('Скопировать карточку')}</Button>}
    {(view.status === 'unavailable' || view.status === 'expired') &&
      <Button variant="primary" type="button" onClick={refreshCard}>{t('Обновить карточку')}</Button>}
  </>}>
    {view.status === 'loading' && <p role="status">{t('Загружаем карточку контакта…')}</p>}
    {view.status === 'expired' && <p role="status">{t('Срок действия карточки контакта истёк.')}</p>}
    {view.status === 'ready' && <div className="form-fields">
      <p>{t('Карточка подтверждает ID вашего профиля.')}</p>
      <label>{t('Карточка контакта')}
        <textarea rows={5} readOnly value={view.card.text} onFocus={event => event.currentTarget.select()}/>
      </label>
      {view.copy === 'copied' && <p role="status">{t('Скопировано в буфер обмена.')}</p>}
      {view.card.inviteCodesAvailable === true && ownInvites && <FriendsOwnInvitations profileId={profileId} access={ownInvites}/>}
    </div>}
  </Modal>;
}
