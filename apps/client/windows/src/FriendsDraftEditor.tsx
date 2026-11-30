import { useId, useLayoutEffect, useRef, useState } from 'react';
import { messagePreview } from '../../../../shared/chat-format.mjs';
import { Icon } from './Controls';
import { FormattingTextarea } from './FormattingTextarea';
import { MessageText } from './MessageText';
import { t } from './i18n';
import { Button } from './ui/Button';

const draftLimit = 4096;
export type FriendsReplyTarget = { messageId: string; direction: 'incoming' | 'outgoing' };

export function FriendsDraftEditor({ peerId, token, initialText, save, send, sendToken, queueAttachment, attachmentToken,
  createInteractive, reply, onCancelReply, onClear, onUnavailable, openAlternateDevices }: {
  peerId: string;
  token: string;
  initialText: string;
  save: NonNullable<NonNullable<Window['desktop']>['saveFriendsDraft']>;
  send?: NonNullable<NonNullable<Window['desktop']>['sendFriendsConversation']>;
  sendToken?: string;
  queueAttachment?: NonNullable<Window['desktop']>['queueFriendsAttachment'];
  attachmentToken?: string;
  createInteractive?(kind: 'poll' | 'checklist'): void;
  openAlternateDevices?(trigger: HTMLButtonElement): void;
  reply?: { target: FriendsReplyTarget; text: string; attachment?: true };
  onCancelReply?(): void;
  onClear(callback: () => void): () => void;
  onUnavailable(): void;
}) {
  const [text, setText] = useState(initialText);
  const [status, setStatus] = useState<'idle' | 'saving' | 'saved' | 'error'>(initialText ? 'saved' : 'idle');
  const [sendStatus, setSendStatus] = useState<
    'idle' | 'sending' | 'queued' | 'recovered' | 'retry-ready' | 'signal-recovery-required' | 'error'
  >('idle');
  const [attachmentStatus, setAttachmentStatus] = useState<'idle' | 'selecting' | 'queued' | 'error'>('idle');
  const [showPreview, setShowPreview] = useState(false);
  const input = useRef<HTMLTextAreaElement>(null);
  const previewButton = useRef<HTMLButtonElement>(null);
  const restoreInputFocus = useRef(false);
  const previousReply = useRef(reply?.target);
  const active = useRef(false);
  const generation = useRef(0);
  const scope = useRef(0);
  const attachmentScope = useRef(0);
  const draft = useRef({ text: initialText, revision: 0 });
  const sendPending = useRef(false);
  const attachmentPending = useRef(false);
  const previousToken = useRef(token);
  const id = useId();
  const canSend = Boolean(send && sendToken);
  const canAttach = Boolean(queueAttachment && attachmentToken);

  useLayoutEffect(() => {
    const changed = previousReply.current !== reply?.target;
    previousReply.current = reply?.target;
    if (changed && reply && showPreview) {
      restoreInputFocus.current = true;
      setShowPreview(false);
    } else if (!showPreview && restoreInputFocus.current) {
      restoreInputFocus.current = false;
      input.current?.focus();
    }
  }, [reply, showPreview]);

  useLayoutEffect(() => {
    active.current = true;
    function invalidate() {
      active.current = false;
      generation.current++;
      scope.current++;
      attachmentScope.current++;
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
    if (!send || !sendToken || sendPending.current || attachmentPending.current || !submitted.text.trim() ||
        !active.current || document.hidden || !document.hasFocus()) return;
    const current = scope.current;
    const mayDisplay = () => active.current && current === scope.current && !document.hidden && document.hasFocus();
    sendPending.current = true;
    setSendStatus('sending');
    if (showPreview) previewButton.current?.focus();
    else input.current?.focus();
    try {
      const result = reply ? await send(peerId, submitted.text, sendToken, reply.target) : await send(peerId, submitted.text, sendToken);
      if (!mayDisplay()) return;
      if (result.status === 'queued') {
        setSendStatus('queued');
        if (draft.current.revision === submitted.revision) void persist('');
      } else if (result.status === 'recovered' || result.status === 'retry-ready' || result.status === 'signal-recovery-required') {
        setSendStatus(result.status);
      }
      else if (result.status === 'locked' || result.status === 'identity-required') onUnavailable();
      else setSendStatus('error');
    } catch {
      if (mayDisplay()) setSendStatus('error');
    } finally {
      sendPending.current = false;
    }
  }

  async function pickAttachment() {
    if (!queueAttachment || !attachmentToken || attachmentPending.current || sendPending.current ||
        !active.current || document.hidden || !document.hasFocus()) return;
    const current = attachmentScope.current;
    const mayDisplay = () => active.current && current === attachmentScope.current && !document.hidden && document.hasFocus();
    attachmentPending.current = true;
    setAttachmentStatus('selecting');
    try {
      const result = await queueAttachment({ peerId, token: attachmentToken });
      if (!mayDisplay()) return;
      if (result.status === 'locked') onUnavailable();
      else setAttachmentStatus(result.status === 'queued' ? 'queued' : result.status === 'cancelled' ? 'idle' : 'error');
    } catch {
      if (mayDisplay()) setAttachmentStatus('error');
    } finally {
      attachmentPending.current = false;
    }
  }

  function cancelReply() {
    if (sendPending.current || !active.current || document.hidden || !document.hasFocus()) return;
    onCancelReply?.();
    if (showPreview) closePreview();
    else input.current?.focus();
  }

  function closePreview() {
    restoreInputFocus.current = true;
    setShowPreview(false);
  }

  return <form className="form-fields friends-draft-editor" aria-busy={sendStatus === 'sending' || attachmentStatus === 'selecting' || undefined}
    onSubmit={event => { event.preventDefault(); void submit(); }}>
    {canSend && reply && <div className="member-compose-context chat-reply-draft">
      <Icon name="reply" size={16}/>
      <div><span className="chat-reply-text" dir="auto">
        {(reply.attachment ? reply.text : messagePreview(reply.text, t('Спойлер'))).slice(0, 240)}
      </span></div>
      <button type="button" className="icon-button" aria-label={t('Отменить ответ')} disabled={sendStatus === 'sending'}
        onClick={cancelReply}>×</button>
    </div>}
    <div className="friends-draft-field">
      <label htmlFor={id + '-input'}>{t(canSend ? 'Сообщение' : 'Черновик сообщения')}</label>
      <div className="chat-input-shell friends-draft-input" data-preview={showPreview} data-attachment={canAttach} onKeyDown={event => {
        if (showPreview && event.key === 'Escape' && !event.nativeEvent.isComposing && event.nativeEvent.keyCode !== 229) {
          event.preventDefault();
          event.stopPropagation();
          closePreview();
        }
      }}>
        {canAttach && <div className="chat-attachment-control">
          <button type="button" className="chat-attach" aria-label={t('Прикрепить файл')} title={t('Прикрепить файл')}
            aria-disabled={attachmentStatus === 'selecting' || sendStatus === 'sending' || undefined}
            onClick={() => void pickAttachment()}><Icon name="plus" size={22}/></button>
        </div>}
        <button ref={previewButton} type="button" className="chat-preview-toggle icon-button"
          title={t(showPreview ? 'Отключить предпросмотр' : 'Предпросмотр')}
          aria-label={t(showPreview ? 'Отключить предпросмотр' : 'Предпросмотр')} aria-pressed={showPreview}
          onClick={() => showPreview ? closePreview() : setShowPreview(true)}><Icon name="eye" size={18}/></button>
        {showPreview && <div className="chat-compose-preview member-message-text" tabIndex={0} dir="auto" role="region" aria-label={t('Предпросмотр')}>
          <MessageText text={text} preview allowRemotePreview={false}/>
        </div>}
        <FormattingTextarea ref={input} id={id + '-input'} rows={3} maxLength={draftLimit} value={text} dir="auto"
          autoComplete="off" spellCheck={false} aria-describedby={canSend ? undefined : id}
          readOnly={showPreview} aria-hidden={showPreview || undefined} tabIndex={showPreview ? -1 : undefined}
          onChange={event => {
            if (!sendPending.current) setSendStatus('idle');
            void persist(event.target.value);
          }}
          onKeyDown={event => {
            if (showPreview) return;
            if (canSend && reply && event.key === 'Escape' && !event.nativeEvent.isComposing && event.nativeEvent.keyCode !== 229) {
              event.preventDefault();
              event.stopPropagation();
              cancelReply();
              return;
            }
            if (!canSend || event.defaultPrevented || event.key !== 'Enter' || event.shiftKey ||
                event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
            event.preventDefault();
            if (!event.repeat) void submit();
          }}/>
      </div>
    </div>
    {createInteractive && <div className="modal-actions">
      <Button type="button" onClick={() => createInteractive('checklist')}>{t('Интерактивный список')}</Button>
      <Button type="button" onClick={() => createInteractive('poll')}>{t('Создать опрос')}</Button>
    </div>}
    {canSend
      ? <div><Button type="submit" variant="primary" disabled={!text.trim() || sendStatus === 'sending' || attachmentStatus === 'selecting'}>{t('Отправить')}</Button></div>
      : <p id={id}>{t('Отправка пока недоступна. Черновик сохраняется на этом устройстве.')}</p>}
    {sendStatus === 'sending' && <p role="status">{t('Сохраняем сообщение в очереди…')}</p>}
    {sendStatus === 'queued' && <p role="status">{t('Сообщение добавлено в очередь.')}</p>}
    {sendStatus === 'recovered' && <p role="status">{t('Предыдущий ответ уже в очереди. Текущий текст остался в редакторе.')}</p>}
    {sendStatus === 'retry-ready' && <p role="status">{t('Текущий текст остался в редакторе. Для отправки нажмите «Отправить» ещё раз.')}</p>}
    {sendStatus === 'signal-recovery-required' && <>
      <p className="text-error" role="alert">
        {t('Клиент не получил квитанцию первого защищённого сообщения. Для отправки нужно заново подтвердить защищённое соединение. Текст остался в редакторе.')}
      </p>
      {openAlternateDevices && <div>
        <Button type="button" aria-haspopup="dialog" onClick={event => openAlternateDevices(event.currentTarget)}>
          {t('Подключить другое устройство')}
        </Button>
      </div>}
    </>}
    {sendStatus === 'error' && <p className="text-error" role="alert">{t('Не удалось добавить сообщение в очередь.')}</p>}
    {attachmentStatus === 'queued' && <p role="status">{t('Файл добавлен в очередь.')}</p>}
    {attachmentStatus === 'error' && <p className="text-error" role="alert">{t('Не удалось добавить файл в очередь.')}</p>}
    {status === 'saving' && <p role="status">{t('Сохраняем…')}</p>}
    {status === 'saved' && <p role="status">{t('Черновик сохранён.')}</p>}
    {status === 'error' && <>
      <p id={id + '-error'} className="text-error" role="alert">{t('Не удалось сохранить черновик.')}</p>
      <div><Button type="button" aria-describedby={id + '-error'} onClick={() => {
        if (showPreview) closePreview();
        else input.current?.focus();
        void persist(text);
      }}>{t('Повторить')}</Button></div>
    </>}
  </form>;
}
