import { useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { messagePreview } from '../../../../shared/chat-format.mjs';
import { listFriendsDraftPreviewLinks, readFriendsDraftPreviewSuffix } from '../../../../shared/friends-link-preview.mjs';
import { Icon } from './Controls';
import { FormattingTextarea } from './FormattingTextarea';
import { MessageText } from './MessageText';
import { Modal } from './Modal';
import { t } from './i18n';
import { Button } from './ui/Button';
import { VoiceComposer, type VoiceDraft } from './VoiceComposer';

const draftLimit = 4096;
export const friendsVoiceLimit = 1_900_000;
export type FriendsReplyTarget = { messageId: string; direction: 'incoming' | 'outgoing' };
export type FriendsAddressedSendTarget = FriendsAlternateSendTarget & { kind: 'device' | 'standby' };

export function FriendsDraftEditor({ peerId, token, initialText, save, send, sendToken, deliveryRouteMissing, deliveryDiagnostics, openRelayNodes, queueAttachment, queueVoice, attachmentToken,
  prepareLinkPreview, createInteractive, reply, onCancelReply, onClear, onUnavailable, openAlternateDevices, alternateSend, onTypingInput }: {
  peerId: string;
  token: string;
  initialText: string;
  save: NonNullable<NonNullable<Window['desktop']>['saveFriendsDraft']>;
  send?: NonNullable<NonNullable<Window['desktop']>['sendFriendsConversation']>;
  sendToken?: string;
  deliveryRouteMissing?: boolean;
  deliveryDiagnostics?: { open(trigger: HTMLButtonElement): void; disabled: boolean };
  openRelayNodes?(): void;
  queueAttachment?: NonNullable<Window['desktop']>['queueFriendsAttachment'];
  queueVoice?: NonNullable<Window['desktop']>['queueFriendsVoice'];
  attachmentToken?: string;
  prepareLinkPreview?: NonNullable<Window['desktop']>['prepareFriendsLinkPreview'];
  createInteractive?(kind: 'poll' | 'checklist'): void;
  openAlternateDevices?(trigger: HTMLButtonElement): void;
  alternateSend?: {
    targets: FriendsAddressedSendTarget[];
    send(peerId: string, text: string, token: string, target: FriendsAddressedSendTarget): Promise<FriendsConversationSendResult>;
    onDraftCleared(peerId: string, token: string, target: FriendsAddressedSendTarget): void;
  };
  reply?: { target: FriendsReplyTarget; text: string; attachment?: true };
  onCancelReply?(): void;
  onTypingInput?(nonempty: boolean): void;
  onClear(callback: () => void): () => void;
  onUnavailable(): void;
}) {
  const [text, setText] = useState(initialText);
  const [status, setStatus] = useState<'idle' | 'saving' | 'saved' | 'error'>(initialText ? 'saved' : 'idle');
  const [sendStatus, setSendStatus] = useState<
    'idle' | 'sending' | 'queued' | 'recovered' | 'retry-ready' | 'signal-recovery-required' | 'error'
  >('idle');
  const [attachmentStatus, setAttachmentStatus] = useState<'idle' | 'selecting' | 'queued' | 'error'>('idle');
  const [voice, setVoice] = useState<{ peerId: string; attachmentToken: string }>();
  const voiceScope = useRef<typeof voice>(undefined);
  const [voiceStatus, setVoiceStatus] = useState<'idle' | 'queuing' | 'queued' | 'error'>('idle');
  const [showPreview, setShowPreview] = useState(false);
  const [linkPreviewStatus, setLinkPreviewStatus] = useState<'idle' | 'checking' | 'added' | 'failed'>('idle');
  const [linkPreviewSuffix, setLinkPreviewSuffix] = useState(() => readFriendsDraftPreviewSuffix(initialText));
  const linkPreviewRequest = useRef<object>(undefined);
  const [alternateChoice, setAlternateChoice] = useState<FriendsAddressedSendTarget>();
  const alternateButton = useRef<HTMLButtonElement>(null);
  const restoreAlternateFocus = useRef<'trigger' | 'composer' | undefined>(undefined);
  const input = useRef<HTMLTextAreaElement>(null);
  const previewButton = useRef<HTMLButtonElement>(null);
  const restoreInputFocus = useRef(false);
  const previousReply = useRef(reply?.target);
  const active = useRef(false);
  const generation = useRef(0);
  const scope = useRef(0);
  const attachmentScope = useRef(0);
  const draft = useRef({ text: initialText, revision: 0 });
  const persistedDraft = useRef<{ token: string; value: typeof draft.current } | undefined>({ token, value: draft.current });
  const draftSave = useRef<{ token: string; value: typeof draft.current; result: Promise<boolean> }>(undefined);
  const sendPending = useRef(false);
  const attachmentPending = useRef(false);
  const previousToken = useRef(token);
  const id = useId();
  const canSend = Boolean(send && sendToken);
  const deliveryHint = deliveryRouteMissing ? t('Для этого контакта не выбран узел доставки. Черновик сохраняется на этом устройстве.') :
    canSend ? null : t('Отправка пока недоступна. Черновик сохраняется на этом устройстве.');
  const canAttach = Boolean(queueAttachment && attachmentToken);
  const canRecord = Boolean(queueVoice && attachmentToken);
  const recording = canRecord && !!voice && voice.peerId === peerId && voice.attachmentToken === attachmentToken;
  const canSendAlternate = canSend && !!alternateSend && !reply;
  const showAlternateConfirm = canSendAlternate && alternateChoice !== undefined && alternateSend?.targets.includes(alternateChoice);
  const previewHref = useMemo(() => {
    if (!prepareLinkPreview || linkPreviewSuffix || reply || recording) return;
    const links = listFriendsDraftPreviewLinks(text);
    if (links.length === 1) return links[0];
  }, [prepareLinkPreview, linkPreviewSuffix, reply, recording, text]);

  useLayoutEffect(() => {
    if (alternateChoice && !showAlternateConfirm) setAlternateChoice(undefined);
    if (showAlternateConfirm || !restoreAlternateFocus.current) return;
    const restore = restoreAlternateFocus.current;
    restoreAlternateFocus.current = undefined;
    if (restore === 'trigger' && alternateButton.current?.isConnected) alternateButton.current.focus();
    else if (showPreview) previewButton.current?.focus();
    else input.current?.focus();
  }, [alternateChoice, showAlternateConfirm, showPreview]);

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
      voiceScope.current = undefined;
      linkPreviewRequest.current = undefined;
    }
    function clear() {
      invalidate();
      setVoice(undefined);
      setVoiceStatus('idle');
      setLinkPreviewSuffix(undefined);
      setLinkPreviewStatus('idle');
    }
    function visibilityChanged() {
      if (document.hidden) clear();
    }
    const unsubscribe = onClear(clear);
    window.addEventListener('blur', clear);
    document.addEventListener('visibilitychange', visibilityChanged);
    return () => {
      invalidate();
      unsubscribe();
      window.removeEventListener('blur', clear);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [onClear]);

  useLayoutEffect(() => {
    if (voiceScope.current && !recording) {
      voiceScope.current = undefined;
      setVoice(undefined);
      setVoiceStatus('idle');
    }
  }, [recording]);

  useLayoutEffect(() => {
    if (previousToken.current === token) return;
    previousToken.current = token;
    generation.current++;
    scope.current++;
    linkPreviewRequest.current = undefined;
    setLinkPreviewStatus('idle');
    persistedDraft.current = initialText === text ? { token, value: draft.current } : undefined;
    if (initialText === text) setLinkPreviewSuffix(readFriendsDraftPreviewSuffix(initialText));
    setSendStatus('idle');
    if (initialText !== text) setStatus('error');
    else setStatus(text ? 'saved' : 'idle');
  }, [initialText, text, token]);

  function persist(next: string): Promise<boolean> {
    if (!active.current || document.hidden || !document.hasFocus() || next.length > draftLimit) return Promise.resolve(false);
    const current = ++generation.current;
    const mayDisplay = () => active.current && current === generation.current && !document.hidden && document.hasFocus();
    if (next !== draft.current.text) {
      draft.current = { text: next, revision: draft.current.revision + 1 };
      setLinkPreviewSuffix(suffix => suffix && next.endsWith(suffix) ? suffix : undefined);
      if (!linkPreviewRequest.current) setLinkPreviewStatus('idle');
    }
    const value = draft.current;
    setText(next);
    setStatus('saving');
    const result = (async () => {
      try {
        const response = await save(peerId, next, token);
        if (!mayDisplay()) return false;
        if (response.status === 'saved') persistedDraft.current = { token, value };
        if (response.status === 'none' || response.status === 'locked' || response.status === 'identity-required') onUnavailable();
        else setStatus(response.status === 'saved' ? 'saved' : 'error');
        return response.status === 'saved';
      } catch {
        if (mayDisplay()) setStatus('error');
        return false;
      }
    })();
    const saving = { token, value, result };
    draftSave.current = saving;
    void result.then(() => { if (draftSave.current === saving) draftSave.current = undefined; });
    return result;
  }

  async function requestLinkPreview() {
    if (!prepareLinkPreview || !previewHref || linkPreviewRequest.current || sendPending.current || attachmentPending.current ||
        voiceScope.current || previousReply.current || !active.current || document.hidden || !document.hasFocus()) return;
    const submitted = draft.current;
    if (text !== submitted.text) return;
    const job = {};
    const epoch = scope.current;
    linkPreviewRequest.current = job;
    const isCurrent = () => linkPreviewRequest.current === job && scope.current === epoch && active.current &&
      draft.current === submitted && !sendPending.current && !attachmentPending.current && !voiceScope.current &&
      !previousReply.current && !document.hidden && document.hasFocus();
    setLinkPreviewStatus('checking');
    let outcome: 'idle' | 'added' | 'failed' = 'idle';
    try {
      const saved = persistedDraft.current;
      if (saved?.token !== token || saved.value !== submitted) {
        const saving = draftSave.current;
        const confirmed = await (saving?.token === token && saving.value === submitted ? saving.result : persist(submitted.text));
        if (!isCurrent()) return;
        if (!confirmed) { outcome = 'failed'; return; }
      }
      const result = await prepareLinkPreview({ peerId, token, text: submitted.text, href: previewHref });
      if (!isCurrent()) return;
      if (result.status === 'locked') { onUnavailable(); return; }
      const suffix = result.status === 'ready' && typeof result.text === 'string' && result.text.startsWith(submitted.text) &&
        result.text.length <= draftLimit ? result.text.slice(submitted.text.length) : '';
      if (!suffix.startsWith('\n\n> [') || /[\r\n]/.test(suffix.slice(2))) { outcome = 'failed'; return; }
      setLinkPreviewSuffix(suffix);
      const saving = persist(submitted.text + suffix);
      const added = draft.current;
      if (await saving && draft.current === added) outcome = 'added';
    } catch {
      if (isCurrent()) outcome = 'failed';
    } finally {
      if (linkPreviewRequest.current === job) {
        linkPreviewRequest.current = undefined;
        setLinkPreviewStatus(outcome);
      }
    }
  }

  function removeLinkPreview() {
    const current = draft.current.text;
    if (!linkPreviewSuffix || !current.endsWith(linkPreviewSuffix) || sendPending.current ||
        !active.current || document.hidden || !document.hasFocus()) return;
    setLinkPreviewSuffix(undefined);
    setLinkPreviewStatus('idle');
    if (showPreview) previewButton.current?.focus();
    else input.current?.focus();
    void persist(current.slice(0, -linkPreviewSuffix.length));
  }

  async function submit(alternate?: FriendsAddressedSendTarget) {
    const submitted = draft.current;
    if (!send || !sendToken || sendPending.current || attachmentPending.current || voiceScope.current || !submitted.text.trim() ||
        (alternate ? !canSendAlternate || !alternateSend?.targets.includes(alternate) : !!showAlternateConfirm) ||
        !active.current || document.hidden || !document.hasFocus()) return;
    const current = scope.current;
    const mayDisplay = () => active.current && current === scope.current && !document.hidden && document.hasFocus();
    onTypingInput?.(false);
    linkPreviewRequest.current = undefined;
    setLinkPreviewStatus('idle');
    sendPending.current = true;
    setSendStatus('sending');
    if (showPreview) previewButton.current?.focus();
    else input.current?.focus();
    try {
      const result = alternate && alternateSend
        ? await alternateSend.send(peerId, submitted.text, sendToken, alternate)
        : await (reply ? send(peerId, submitted.text, sendToken, reply.target) : send(peerId, submitted.text, sendToken));
      if (!mayDisplay()) return;
      if (result.status === 'queued') {
        setSendStatus('queued');
        if (draft.current.revision === submitted.revision) {
          if (!alternate) void persist('');
          else if (await persist('') && mayDisplay()) alternateSend?.onDraftCleared(peerId, sendToken, alternate);
        }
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
    if (!queueAttachment || !attachmentToken || attachmentPending.current || sendPending.current || voiceScope.current ||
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

  function startVoice() {
    if (!queueVoice || !attachmentToken || voiceScope.current || attachmentPending.current || sendPending.current ||
        !active.current || document.hidden || !document.hasFocus()) return;
    const current = { peerId, attachmentToken };
    voiceScope.current = current;
    setVoice(current);
    setVoiceStatus('idle');
    onTypingInput?.(false);
  }

  function cancelVoice() {
    if (attachmentPending.current) return;
    voiceScope.current = undefined;
    setVoice(undefined);
    setVoiceStatus('idle');
    if (showPreview) previewButton.current?.focus();
    else input.current?.focus();
  }

  async function queueRecordedVoice({ file }: VoiceDraft) {
    const current = voiceScope.current;
    if (!queueVoice || !current || current !== voice || current.peerId !== peerId || current.attachmentToken !== attachmentToken ||
        attachmentPending.current || sendPending.current || !active.current || document.hidden || !document.hasFocus()) return;
    const mediaType = file.type;
    if ((mediaType !== 'audio/webm' && mediaType !== 'audio/ogg') || file.size < 1 || file.size > friendsVoiceLimit) {
      setVoiceStatus('error');
      return;
    }
    const mayUseRecording = () => active.current && voiceScope.current === current && !document.hidden && document.hasFocus();
    attachmentPending.current = true;
    setVoiceStatus('queuing');
    let bytes: Uint8Array | undefined;
    try {
      bytes = new Uint8Array(await file.arrayBuffer());
      if (!mayUseRecording()) return;
      if (bytes.byteLength !== file.size || bytes.byteLength > friendsVoiceLimit) {
        setVoiceStatus('error');
        return;
      }
      const result = await queueVoice({ peerId, token: current.attachmentToken, mediaType, bytes });
      if (!mayUseRecording()) return;
      if (result.status === 'locked') onUnavailable();
      else if (result.status === 'queued') {
        voiceScope.current = undefined;
        setVoice(undefined);
        setVoiceStatus('queued');
        if (showPreview) previewButton.current?.focus();
        else input.current?.focus();
      } else setVoiceStatus('error');
    } catch {
      if (mayUseRecording()) setVoiceStatus('error');
    } finally {
      bytes?.fill(0);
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

  function closeAlternate(restore: 'trigger' | 'composer') {
    restoreAlternateFocus.current = restore;
    setAlternateChoice(undefined);
  }

  return <><form className="form-fields friends-draft-editor"
    aria-busy={sendStatus === 'sending' || attachmentStatus === 'selecting' || voiceStatus === 'queuing' ||
      linkPreviewStatus === 'checking' || undefined}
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
            aria-disabled={attachmentStatus === 'selecting' || sendStatus === 'sending' || recording || undefined}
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
          autoComplete="off" spellCheck={false} aria-describedby={deliveryHint ? id : undefined}
          readOnly={showPreview} aria-hidden={showPreview || undefined} tabIndex={showPreview ? -1 : undefined}
          onChange={event => {
            const next = event.target.value;
            if (!sendPending.current) {
              setSendStatus('idle');
              if (!voiceScope.current && active.current && next !== draft.current.text && next.length <= draftLimit) {
                onTypingInput?.(Boolean(next.trim()));
              }
            }
            void persist(next);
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
    {!recording && (previewHref || linkPreviewSuffix) && <div className="friends-draft-send-actions">
      {linkPreviewSuffix
        ? <Button type="button" disabled={sendStatus === 'sending'} onClick={removeLinkPreview}>
          {t('Удалить предпросмотр ссылки')}
        </Button>
        : <Button type="button" disabled={linkPreviewStatus === 'checking' || sendStatus === 'sending' || attachmentStatus === 'selecting'}
          onClick={() => void requestLinkPreview()}>{t('Добавить предпросмотр ссылки')}</Button>}
    </div>}
    {linkPreviewStatus === 'checking' && <p role="status">{t('Проверяем ссылку…')}</p>}
    {linkPreviewStatus === 'added' && <p role="status">{t('Предпросмотр ссылки добавлен.')}</p>}
    {linkPreviewStatus === 'failed' && <p className="text-error" role="alert">{t('Не удалось добавить предпросмотр ссылки.')}</p>}
    {createInteractive && <div className="modal-actions">
      <Button type="button" onClick={() => createInteractive('checklist')}>{t('Интерактивный список')}</Button>
      <Button type="button" onClick={() => createInteractive('poll')}>{t('Создать опрос')}</Button>
    </div>}
    {recording && <VoiceComposer busy={voiceStatus === 'queuing'} onCancel={cancelVoice}
      onSend={value => void queueRecordedVoice(value)}/>}
    {!recording && (canSend || canRecord) && <div className="friends-draft-send-actions">
        {canSend && <Button type="submit" variant="primary" disabled={!text.trim() || sendStatus === 'sending' || attachmentStatus === 'selecting'}>{t('Отправить')}</Button>}
        {canRecord && <Button type="button" disabled={attachmentStatus === 'selecting' || sendStatus === 'sending'}
          onClick={startVoice}><Icon name="mic" size={18}/>{t('Записать голосовое')}</Button>}
        {canSendAlternate && alternateSend?.targets.map(target => <Button key={target.kind} type="button" className="friends-alternate-send"
          aria-haspopup="dialog" disabled={!text.trim() || sendStatus === 'sending' || attachmentStatus === 'selecting'}
          onClick={event => {
            if (active.current && !document.hidden && document.hasFocus() && !sendPending.current && !attachmentPending.current) {
              alternateButton.current = event.currentTarget;
              setAlternateChoice(target);
            }
          }}>{t(target.kind === 'standby' ? 'Отправить через резервный Relay' : 'Отправить на другое устройство')}</Button>)}
      </div>}
    {deliveryHint && <p id={id}>{deliveryHint}</p>}
    {(deliveryDiagnostics || openRelayNodes) && <div className="friends-draft-send-actions">
      {openRelayNodes && <Button type="button" onClick={openRelayNodes}>{t('Открыть узлы')}</Button>}
      {deliveryDiagnostics && <Button type="button" className="friends-relay-diagnostics-open" aria-haspopup="dialog"
        aria-disabled={deliveryDiagnostics.disabled || undefined}
        onClick={event => deliveryDiagnostics.open(event.currentTarget)}>{t('Диагностика доставки')}</Button>}
    </div>}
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
    {voiceStatus === 'queued' && <p role="status">{t('Сообщение добавлено в очередь.')}</p>}
    {voiceStatus === 'error' && <p className="text-error" role="alert">{t('Не удалось добавить сообщение в очередь.')}</p>}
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
  </form>
    {showAlternateConfirm && alternateChoice && <Modal title={t(alternateChoice.kind === 'standby' ? 'Отправить через резервный Relay' : 'Отправить на другое устройство')}
      onClose={() => closeAlternate('trigger')}>
      <p>{t(alternateChoice.kind === 'standby' ? 'Отправить текущий текст через этот Relay?' : 'Отправить текущий текст только на это устройство?')}</p>
      <p dir="auto">{alternateChoice.label}</p>
      <div className="modal-actions">
        <Button type="button" onClick={() => closeAlternate('trigger')}>{t('Отмена')}</Button>
        <Button type="button" variant="primary" onClick={() => {
          closeAlternate('composer');
          void submit(alternateChoice);
        }}>{t('Отправить')}</Button>
      </div>
    </Modal>}
  </>;
}
