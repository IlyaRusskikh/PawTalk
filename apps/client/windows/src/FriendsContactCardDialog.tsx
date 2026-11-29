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
