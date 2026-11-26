import { useId, useLayoutEffect, useRef, useState } from 'react';
import { FormattingTextarea } from './FormattingTextarea';
import { t } from './i18n';
import { Button } from './ui/Button';

const draftLimit = 4096;

export function FriendsDraftEditor({ peerId, token, initialText, save, onClear, onUnavailable }: {
  peerId: string;
  token: string;
  initialText: string;
  save: NonNullable<NonNullable<Window['desktop']>['saveFriendsDraft']>;
  onClear(callback: () => void): () => void;
  onUnavailable(): void;
}) {
  const [text, setText] = useState(initialText);
  const [status, setStatus] = useState<'idle' | 'saving' | 'saved' | 'error'>(initialText ? 'saved' : 'idle');
  const input = useRef<HTMLTextAreaElement>(null);
  const active = useRef(false);
  const generation = useRef(0);
  const previousToken = useRef(token);
  const id = useId();

  useLayoutEffect(() => {
    active.current = true;
    function invalidate() {
      active.current = false;
      generation.current++;
    }
    function visibilityChanged() {
      if (document.hidden) invalidate();
    }
    const unsubscribe = onClear(invalidate);
    window.addEventListener('blur', invalidate);
    document.addEventListener('visibilitychange', visibilityChanged);
    return () => {
      invalidate();
      unsubscribe();
      window.removeEventListener('blur', invalidate);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [onClear]);

  useLayoutEffect(() => {
    if (previousToken.current === token) return;
    previousToken.current = token;
    generation.current++;
    if (initialText !== text) setStatus('error');
    else setStatus(text ? 'saved' : 'idle');
  }, [initialText, text, token]);

  async function persist(next: string) {
    if (!active.current || document.hidden || !document.hasFocus() || next.length > draftLimit) return;
    const current = ++generation.current;
    const mayDisplay = () => active.current && current === generation.current && !document.hidden && document.hasFocus();
    setText(next);
    setStatus('saving');
    try {
      const result = await save(peerId, next, token);
      if (!mayDisplay()) return;
      if (result.status === 'none' || result.status === 'locked' || result.status === 'identity-required') onUnavailable();
      else setStatus(result.status === 'saved' ? 'saved' : 'error');
    } catch {
      if (mayDisplay()) setStatus('error');
    }
  }

  return <div className="form-fields friends-draft-editor">
    <label>{t('Черновик сообщения')}
      <FormattingTextarea ref={input} rows={3} maxLength={draftLimit} value={text} dir="auto"
        autoComplete="off" spellCheck={false} aria-describedby={id} onChange={event => void persist(event.target.value)}/>
    </label>
    <p id={id}>{t('Отправка пока недоступна. Черновик сохраняется на этом устройстве.')}</p>
    {status === 'saving' && <p role="status">{t('Сохраняем…')}</p>}
    {status === 'saved' && <p role="status">{t('Черновик сохранён.')}</p>}
    {status === 'error' && <>
      <p id={id + '-error'} className="text-error" role="alert">{t('Не удалось сохранить черновик.')}</p>
      <div><Button type="button" aria-describedby={id + '-error'} onClick={() => {
        input.current?.focus();
        void persist(text);
      }}>{t('Повторить')}</Button></div>
    </>}
  </div>;
}
