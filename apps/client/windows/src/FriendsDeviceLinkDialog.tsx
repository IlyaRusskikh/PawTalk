import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import { t, useLanguage } from './i18n';
import { Modal } from './Modal';
import { Button } from './ui/Button';

export type FriendsDeviceLinkAccess = NonNullable<NonNullable<Window['desktop']>['linkFriendsDevice']>;
type LinkCode = Extract<FriendsDeviceLinkResult, { status: 'invitation' | 'approved' }>;
type ExpiredLinkCode = LinkCode['status'] | 'response';

export function FriendsDeviceLinkDialog({ profileId, reauthorizing, link, onClear, onClose, onPrivacyDismiss, onLinked }: {
  profileId?: string;
  reauthorizing?: boolean;
  link: FriendsDeviceLinkAccess;
  onClear?(callback: () => void): () => void;
  onClose(): void;
  onPrivacyDismiss(): void;
  onLinked(profileId: string): void;
}) {
  const [invitation, setInvitation] = useState<LinkCode>();
  const [response, setResponse] = useState<Extract<FriendsDeviceLinkResult, { status: 'response' }>>();
  const [result, setResult] = useState<LinkCode>();
  const [entry, setEntry] = useState('');
  const [resume, setResume] = useState(false);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState(false);
  const [expired, setExpired] = useState<ExpiredLinkCode>();
  const active = useRef<object | null>(null);
  const generation = useRef(0);
  const pending = useRef<FriendsDeviceLinkRequest[0] | null>(null);
  const formPanel = useRef<HTMLDivElement>(null);
  const restoreFocus = useRef(false);
  const language = useLanguage();
  const joiningResult = response || resume;
  const expiresAtMs = result?.expiresAtMs ?? response?.expiresAtMs ?? invitation?.expiresAtMs;
  const expiry = expiresAtMs === undefined ? null : new Date(expiresAtMs);

  function invalidate() {
    active.current = null;
    generation.current++;
    restoreFocus.current = false;
  }

  function close() {
    invalidate();
    onClose();
  }

  const expire = useCallback((code: ExpiredLinkCode) => {
    if (!active.current) return;
    generation.current++;
    setInvitation(undefined);
    setResponse(undefined);
    setResult(undefined);
    setEntry('');
    setResume(false);
    setError(false);
    setExpired(code);
  }, []);

  useLayoutEffect(() => {
    active.current = {};
    const unsubscribe = onClear?.(() => {
      // A native confirmation can revoke the renderer's foreground. The IPC
      // checks the original document and captures a fresh foreground lease.
      if (pending.current !== 'approve' && pending.current !== 'adopt') {
        invalidate();
        onPrivacyDismiss();
      }
    });
    return () => { invalidate(); unsubscribe?.(); };
  }, [onClear, onPrivacyDismiss]);

  useLayoutEffect(() => {
    if (expiresAtMs === undefined) return;
    let timer: number | undefined;
    function checkExpiry() {
      window.clearTimeout(timer);
      if (expiresAtMs === undefined || !active.current) return;
      const remaining = expiresAtMs - Date.now();
      if (remaining > 0) timer = window.setTimeout(checkExpiry, Math.min(remaining, 86_400_000));
      // Approval can already have committed a roster change when its reply is lost.
      else expire(result || pending.current === 'approve' ? 'approved' : profileId ? 'invitation' : 'response');
    }
    checkExpiry();
    window.addEventListener('focus', checkExpiry);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener('focus', checkExpiry);
    };
  }, [expire, expiresAtMs, profileId, result]);

  useLayoutEffect(() => {
    if (working || !restoreFocus.current) return;
    restoreFocus.current = false;
    if (!document.hidden && document.hasFocus() && document.activeElement === document.body) formPanel.current?.focus();
  }, [working]);

  async function exchange(...request: FriendsDeviceLinkRequest) {
    const scope = active.current;
    if (!scope || pending.current !== null) return;
    const timeExpired = () => expiresAtMs !== undefined && Date.now() >= expiresAtMs;
    if (timeExpired()) {
      expire(result ? 'approved' : profileId ? 'invitation' : 'response');
      return;
    }
    const turn = generation.current;
    const current = () => active.current === scope && turn === generation.current;
    pending.current = request[0];
    restoreFocus.current = (request[0] === 'approve' || request[0] === 'adopt') &&
      formPanel.current?.contains(document.activeElement) === true;
    setWorking(true);
    setError(false);
    try {
      const reply = await link(...request);
      if (active.current === scope && (reply.status === 'locked' || document.hidden || !document.hasFocus())) {
        invalidate();
        onPrivacyDismiss();
        return;
      }
      // The native join may commit just before the UI hides the expired code.
      if (reply.status === 'linked' && request[0] === 'adopt' && active.current === scope) {
        onLinked(reply.profileId);
        return;
      }
      if (!current()) return;
      if ('expiresAtMs' in reply && Date.now() >= reply.expiresAtMs) { expire(reply.status); return; }
      if (timeExpired()) {
        expire(result || request[0] === 'approve' ? 'approved' : profileId ? 'invitation' : 'response');
        return;
      }
      if (reply.status === 'unavailable') { setError(true); return; }
      if (reply.status === 'cancelled') {
        if (request[0] === 'cancel') {
          if (expired === 'response') setExpired(undefined);
          else close();
        }
        return;
      }
      setEntry('');
      setExpired(undefined);
      switch (reply.status) {
        case 'invitation': setInvitation(reply); break;
        case 'response': setResponse(reply); break;
        case 'approved': setResult(reply); break;
      }
    } catch {
      if (current()) setError(true);
    } finally {
      pending.current = null;
      if (active.current === scope) setWorking(false);
    }
  }

  function output(label: string, value: string) {
    return <label>{t(label)}<textarea rows={3} readOnly spellCheck={false} value={value} onFocus={event => event.currentTarget.select()}/></label>;
  }
  function input(label: string) {
    return <label>{t(label)}<textarea rows={3} maxLength={12288} spellCheck={false} disabled={working} value={entry}
      onChange={event => setEntry(event.target.value)}/></label>;
  }

  return <Modal title={t(profileId ? 'Добавить устройство Paw' : reauthorizing
    ? 'Авторизовать это устройство Paw' : 'Подключить профиль Paw')} onClose={close}
    className="friends-device-link" error={error ? t('Не удалось продолжить привязку. Проверьте код и срок его действия.') : undefined}>
    <div ref={formPanel} tabIndex={-1} className="form-fields">
      {expired && <p role="status">{t('Срок действия кода привязки истёк.')}</p>}
      {expired === 'approved' ?
        <p>{t('Проверьте список устройств Paw перед новой привязкой. Подтверждение могло уже изменить реестр.')}</p>
        : expired === 'response' ? <Button type="button" variant="quiet" disabled={working}
          onClick={() => void exchange('cancel')}>{t('Начать привязку заново')}</Button>
        : working && (pending.current === 'approve' || pending.current === 'adopt')
          ? <p role="status">{t('Ожидаем подтверждения привязки…')}</p>
        : profileId ? result ? <>
        <p>{t('Передайте код подтверждения на новое устройство.')}</p>
        {output('Код подтверждения привязки', result.code)}
      </> : invitation ? <>
        <p>{t('Вставьте приглашение на новом устройстве, затем перенесите сюда код ответа.')}</p>
        {output('Код приглашения на устройство', invitation.code)}
        <form className="form-fields" onSubmit={event => {
          event.preventDefault();
          if (entry.trim()) void exchange('approve', profileId, invitation.code, entry.trim());
        }}>
          {input('Код ответа устройства')}
          <Button type="submit" variant="primary" disabled={working || !entry.trim()}>{t('Проверить код ответа')}</Button>
        </form>
      </> : <Button type="button" variant="primary" disabled={working}
        onClick={() => void exchange('issue', profileId)}>{t('Создать приглашение на устройство')}</Button> : <>
        {response && <>
          <p>{t('Передайте код ответа на доверенное устройство. После сверки кодов перенесите сюда подтверждение.')}</p>
          {output('Код ответа устройства', response.code)}
          {output('Код сверки устройств', response.fingerprint.match(/.{8}/g)?.join(' ') ?? response.fingerprint)}
        </>}
        <form className="form-fields" onSubmit={event => {
          event.preventDefault();
          if (entry.trim()) void exchange(joiningResult ? 'adopt' : 'respond', entry.trim());
        }}>
          {input(joiningResult ? 'Код подтверждения привязки' : 'Код приглашения на устройство')}
          <Button type="submit" variant="primary" disabled={working || !entry.trim()}>
            {t(joiningResult ? 'Проверить подтверждение' : 'Создать ответ устройства')}
          </Button>
        </form>
        {!joiningResult && <Button type="button" variant="quiet" disabled={working} onClick={() => {
          setResume(true); setEntry(''); setError(false);
        }}>{t('У меня есть код подтверждения привязки')}</Button>}
        {joiningResult && <Button type="button" variant="quiet" disabled={working}
          onClick={() => void exchange('cancel')}>{t('Отменить привязку устройства')}</Button>}
      </>}
      {expiry && <p>{t('Код действует до')} <time dateTime={expiry.toISOString()}>
        {expiry.toLocaleTimeString(language === 'ru' ? 'ru-RU' : 'en-US')}</time></p>}
    </div>
  </Modal>;
}
