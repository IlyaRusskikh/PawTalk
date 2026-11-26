import { useEffect, useRef, useState, type FormEvent } from 'react';
import { t } from './i18n';
import { Modal } from './Modal';
import { Button } from './ui/Button';

const cardTextLimit = 'pawtalk-friends:v1:'.length + Math.ceil(8192 * 4 / 3) + 32;

export function FriendsContactCardDialog({ inspect, onClose }: {
  inspect(text: string): Promise<FriendsContactCardPreview>;
  onClose(): void;
}) {
  const [text, setText] = useState('');
  const [checking, setChecking] = useState(false);
  const [preview, setPreview] = useState<FriendsContactCardPreview | { status: 'unavailable' | 'too-long' }>();
  const pending = useRef(false);
  const field = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    field.current?.focus();
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending.current || !text.trim() || text.length > cardTextLimit) return;
    pending.current = true;
    setChecking(true);
    setPreview(undefined);
    try {
      const result = await inspect(text);
      setPreview(result);
      if (result.status === 'verified-card') setText('');
    } catch {
      setPreview({ status: 'unavailable' });
    } finally {
      pending.current = false;
      setChecking(false);
    }
  }

  const error = preview?.status === 'invalid-card' ? t('Карточка контакта недействительна.') :
    preview?.status === 'card-expired' ? t('Срок действия карточки контакта истёк. Попросите новую карточку.') :
    preview?.status === 'too-long' ? t('Карточка контакта слишком длинная.') :
    preview?.status === 'unavailable' ? t('Не удалось проверить карточку контакта. Попробуйте ещё раз.') : undefined;

  return <Modal title={t('Проверить карточку контакта')} error={error} onClose={onClose}>
    <form onSubmit={submit}>
      <div className="form-fields">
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
      </div>
      <div className="modal-actions">
        <Button type="button" onClick={onClose}>{t('Закрыть')}</Button>
        <Button variant="primary" type="submit" disabled={checking || !text.trim() || text.length > cardTextLimit}>{t('Проверить')}</Button>
      </div>
    </form>
  </Modal>;
}
