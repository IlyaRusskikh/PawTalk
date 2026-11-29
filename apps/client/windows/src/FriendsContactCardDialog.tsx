import { useEffect, useLayoutEffect, useRef, useState, type FormEvent } from 'react';
import { t } from './i18n';
import { Modal } from './Modal';
import { Button } from './ui/Button';

const cardTextLimit = 'pawtalk-friends:v1:'.length + Math.ceil(8192 * 4 / 3) + 32;

export function FriendsContactCardVerifier({ inspect, onClear, onClose }: {
  inspect(text: string): Promise<FriendsContactCardPreview>;
  onClear?(callback: () => void): () => void;
  onClose?(): void;
}) {
  const [text, setText] = useState('');
  const [checking, setChecking] = useState(false);
  const [preview, setPreview] = useState<FriendsContactCardPreview | { status: 'unavailable' | 'too-long' }>();
  const generation = useRef(0);
  const pending = useRef(false);
  const field = useRef<HTMLTextAreaElement>(null);
  const modal = Boolean(onClose);

  useLayoutEffect(() => {
    function clear() {
      generation.current++;
      pending.current = false;
      setChecking(false);
      setText('');
      setPreview(undefined);
    }
    function visibilityChanged() {
      if (document.hidden) clear();
    }
    const unsubscribe = onClear?.(clear);
    window.addEventListener('blur', clear);
    document.addEventListener('visibilitychange', visibilityChanged);
    return () => {
      generation.current++;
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
    try {
      const result = await inspect(text);
      if (!isCurrent()) return;
      setPreview(result);
      if (result.status === 'verified-card') setText('');
    } catch {
      if (isCurrent()) setPreview({ status: 'unavailable' });
    } finally {
      if (generation.current === current) {
        pending.current = false;
        setChecking(false);
      }
    }
  }

  const error = preview?.status === 'invalid-card' ? t('Карточка контакта недействительна.') :
    preview?.status === 'card-expired' ? t('Срок действия карточки контакта истёк. Попросите новую карточку.') :
    preview?.status === 'too-long' ? t('Карточка контакта слишком длинная.') :
    preview?.status === 'unavailable' ? t('Не удалось проверить карточку контакта. Попробуйте ещё раз.') : undefined;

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
          }}/>
      </label>
      {checking && <p role="status">{t('Проверяем подпись карточки…')}</p>}
      {preview?.status === 'verified-card' && <>
        <p role="status">{t('Подпись карточки действительна. Сверьте ID профиля с владельцем по другому каналу связи.')}</p>
        <p>{t('Для отправки запроса в друзья нужен отдельный код приглашения.')}</p>
        <label>{t('ID профиля')}
          <input readOnly value={preview.profileId} onFocus={event => event.currentTarget.select()}/>
        </label>
      </>}
      {!modal && verifyButton}
    </div>
    {onClose && <div className="modal-actions">
      <Button type="button" onClick={onClose}>{t('Закрыть')}</Button>
      {verifyButton}
    </div>}
  </form>;
  return onClose ? <Modal title={t('Проверить карточку контакта')} error={error} onClose={onClose}>{form}</Modal> : form;
}

type OwnCard = { text: string; expiresAtMs: number };
type OwnCardView = { status: 'loading' | 'unavailable' | 'expired' } |
  { status: 'ready'; card: OwnCard; copy: 'idle' | 'pending' | 'copied' | 'error' };

export function FriendsOwnContactCard({ profileId, load, copy, onClear, onClose, onPrivacyDismiss }: {
  profileId: string;
  load(profileId: string): Promise<OwnCard>;
  copy(profileId: string, text: string): Promise<void>;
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
    </div>}
  </Modal>;
}
