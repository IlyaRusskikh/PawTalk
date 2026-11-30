import { useLayoutEffect, useRef, useState } from 'react';
import { t, useLanguage } from './i18n';
import { Modal } from './Modal';
import { Button } from './ui/Button';

export type FriendsDeviceLinkAccess = NonNullable<NonNullable<Window['desktop']>['linkFriendsDevice']>;
type LinkCode = Extract<FriendsDeviceLinkResult, { status: 'invitation' | 'approved' }>;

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
  const active = useRef(false);
  const pending = useRef<FriendsDeviceLinkRequest[0] | null>(null);
  const language = useLanguage();

  useLayoutEffect(() => {
    active.current = true;
    const unsubscribe = onClear?.(() => {
      // A native confirmation can revoke the renderer's foreground. The IPC
      // checks the original document and captures a fresh foreground lease.
      if (pending.current !== 'approve' && pending.current !== 'adopt') onPrivacyDismiss();
    });
    return () => { active.current = false; unsubscribe?.(); };
  }, [onClear, onPrivacyDismiss]);

  async function exchange(...request: FriendsDeviceLinkRequest) {
    if (!active.current || pending.current !== null) return;
    pending.current = request[0];
    setWorking(true);
    setError(false);
    try {
      const reply = await link(...request);
      if (!active.current) return;
      if (reply.status === 'locked') { onPrivacyDismiss(); return; }
      if (reply.status === 'unavailable') { setError(true); return; }
      if (reply.status === 'cancelled') {
        if (request[0] === 'cancel') onClose();
        return;
      }
      setEntry('');
      switch (reply.status) {
        case 'invitation': setInvitation(reply); break;
        case 'response': setResponse(reply); break;
        case 'approved': setResult(reply); break;
        case 'linked': onLinked(reply.profileId);
      }
    } catch {
      if (active.current) setError(true);
    } finally {
      pending.current = null;
      if (active.current) setWorking(false);
    }
  }

  const joiningResult = response || resume;
  const expiresAtMs = result?.expiresAtMs ?? response?.expiresAtMs ?? invitation?.expiresAtMs;
  const expiry = expiresAtMs === undefined ? null : new Date(expiresAtMs);
  function output(label: string, value: string) {
    return <label>{t(label)}<textarea rows={3} readOnly spellCheck={false} value={value} onFocus={event => event.currentTarget.select()}/></label>;
  }
  function input(label: string) {
    return <label>{t(label)}<textarea rows={3} maxLength={12288} spellCheck={false} disabled={working} value={entry}
      onChange={event => setEntry(event.target.value)}/></label>;
  }

  return <Modal title={t(profileId ? 'Добавить устройство Paw' : reauthorizing
    ? 'Авторизовать это устройство Paw' : 'Подключить профиль Paw')} onClose={onClose}
    className="friends-device-link" error={error ? t('Не удалось продолжить привязку. Проверьте код и срок его действия.') : undefined}>
    <div className="form-fields">
      {profileId ? result ? <>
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
