import { useId, useLayoutEffect, useRef, useState } from 'react';
import { FormattingTextarea } from './FormattingTextarea';
import { t } from './i18n';
import { Button } from './ui/Button';

const draftLimit = 4096;

export function FriendsDraftEditor({ peerId, token, initialText, save, send, sendToken, onClear, onUnavailable }: {
  peerId: string;
  token: string;
  initialText: string;
  save: NonNullable<NonNullable<Window['desktop']>['saveFriendsDraft']>;
  send?: NonNullable<NonNullable<Window['desktop']>['sendFriendsConversation']>;
  sendToken?: string;
  onClear(callback: () => void): () => void;
  onUnavailable(): void;
}) {
  const [text, setText] = useState(initialText);
  const [status, setStatus] = useState<'idle' | 'saving' | 'saved' | 'error'>(initialText ? 'saved' : 'idle');
  const [sendStatus, setSendStatus] = useState<'idle' | 'sending' | 'queued' | 'error'>('idle');
  const input = useRef<HTMLTextAreaElement>(null);
  const active = useRef(false);
  const generation = useRef(0);
  const scope = useRef(0);
  const draft = useRef({ text: initialText, revision: 0 });
  const sendPending = useRef(false);
  const previousToken = useRef(token);
  const id = useId();
  const canSend = Boolean(send && sendToken);

  useLayoutEffect(() => {
    active.current = true;
    function invalidate() {
      active.current = false;
      generation.current++;
      scope.current++;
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
    scope.current++;
    setSendStatus('idle');
    if (initialText !== text) setStatus('error');
    else setStatus(text ? 'saved' : 'idle');
  }, [initialText, text, token]);

  async function persist(next: string) {
    if (!active.current || document.hidden || !document.hasFocus() || next.length > draftLimit) return;
    const current = ++generation.current;
    const mayDisplay = () => active.current && current === generation.current && !document.hidden && document.hasFocus();
    if (next !== draft.current.text) draft.current = { text: next, revision: draft.current.revision + 1 };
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

  async function submit() {
    const submitted = draft.current;
    if (!send || !sendToken || sendPending.current || !submitted.text.trim() ||
        !active.current || document.hidden || !document.hasFocus()) return;
    const current = scope.current;
    const mayDisplay = () => active.current && current === scope.current && !document.hidden && document.hasFocus();
    sendPending.current = true;
    setSendStatus('sending');
    input.current?.focus();
    try {
      const result = await send(peerId, submitted.text, sendToken);
      if (!mayDisplay()) return;
      if (result.status === 'queued') {
        setSendStatus('queued');
        if (draft.current.revision === submitted.revision) void persist('');
      } else if (result.status === 'locked' || result.status === 'identity-required') onUnavailable();
      else setSendStatus('error');
    } catch {
      if (mayDisplay()) setSendStatus('error');
    } finally {
      sendPending.current = false;
    }
  }

  return <form className="form-fields friends-draft-editor" aria-busy={sendStatus === 'sending' || undefined}
    onSubmit={event => { event.preventDefault(); void submit(); }}>
    <label>{t(canSend ? 'Сообщение' : 'Черновик сообщения')}
      <FormattingTextarea ref={input} rows={3} maxLength={draftLimit} value={text} dir="auto"
        autoComplete="off" spellCheck={false} aria-describedby={canSend ? undefined : id}
        onChange={event => {
          if (!sendPending.current) setSendStatus('idle');
          void persist(event.target.value);
        }}
        onKeyDown={event => {
          if (!canSend || event.defaultPrevented || event.key !== 'Enter' || event.shiftKey ||
              event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
          event.preventDefault();
          if (!event.repeat) void submit();
        }}/>
    </label>
    {canSend
      ? <div><Button type="submit" variant="primary" disabled={!text.trim() || sendStatus === 'sending'}>{t('Отправить')}</Button></div>
      : <p id={id}>{t('Отправка пока недоступна. Черновик сохраняется на этом устройстве.')}</p>}
    {sendStatus === 'sending' && <p role="status">{t('Сохраняем сообщение в очереди…')}</p>}
    {sendStatus === 'queued' && <p role="status">{t('Сообщение добавлено в очередь.')}</p>}
    {sendStatus === 'error' && <p className="text-error" role="alert">{t('Не удалось добавить сообщение в очередь.')}</p>}
    {status === 'saving' && <p role="status">{t('Сохраняем…')}</p>}
    {status === 'saved' && <p role="status">{t('Черновик сохранён.')}</p>}
    {status === 'error' && <>
      <p id={id + '-error'} className="text-error" role="alert">{t('Не удалось сохранить черновик.')}</p>
      <div><Button type="button" aria-describedby={id + '-error'} onClick={() => {
        input.current?.focus();
        void persist(text);
      }}>{t('Повторить')}</Button></div>
    </>}
  </form>;
}
