import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type MouseEvent } from 'react';
import { createPortal, flushSync } from 'react-dom';
import { messagePreview, messageQuotePreview } from '../../../../shared/chat-format.mjs';
import { isFriendsGIFFile, maxLocalFriendsGIFBytes } from '../../../../shared/friends-local-gif.mjs';
import { Avatar } from './Avatar';
import { ContextMenu, type MenuItem } from './ContextMenu';
import { ChecklistDialog } from './Checklist';
import { Icon } from './Controls';
import { FriendsAttachmentThumbnail, useFriendsAttachmentThumbnails } from './FriendsAttachmentThumbnails';
import { FriendsAlternateDevicesDialog, type FriendsAlternateDeviceAccess, type FriendsAlternateInvitationAccess } from './FriendsAlternateDevicesDialog';
import { FriendsConversationBookmarks } from './FriendsConversationBookmarks';
import { FriendsDirectory, type FriendsDirectoryAccess } from './FriendsDirectory';
import { FriendsDraftEditor, friendsVoiceLimit, type FriendsAddressedSendTarget, type FriendsDraftRestoreGuard, type FriendsGalleryAccess, type FriendsReplyTarget } from './FriendsDraftEditor';
import { FriendsHistorySearch, FriendsRailSearchButton, type FriendsHistorySearchTarget } from './FriendsHistorySearch';
import { FriendsInteractiveCard, type FriendsInteractiveAction, type FriendsInteractiveCreation } from './FriendsInteractiveCard';
import { FriendsDeliveryButton, FriendsDeliveryDialog, FriendsRelayDiagnosticsDialog } from './FriendsMessageDelivery';
import { FriendsNotificationDialog, type FriendsNotificationsAccess } from './FriendsNotificationDialog';
import { FriendsPeerProfileDialog, type FriendsPeerProfileAccess } from './FriendsPeerProfileDialog';
import { FriendsRelationshipDialog, type FriendsRelationshipAccess, type RelationshipAction } from './FriendsRelationshipDialog';
import { FriendsTypingIndicator, useFriendsTyping, type FriendsTypingAccess } from './FriendsTyping';
import { FriendsSharedPinList, useFriendsSharedPins } from './FriendsSharedPins';
import { shortFriendsId } from './friendsDisplayId';
import { t } from './i18n';
import { MessageText } from './MessageText';
import { Modal } from './Modal';
import { PollDialog } from './PollDialog';
import { Button } from './ui/Button';
import { VideoViewer } from './VideoViewer';
import { VoicePlayer } from './VoicePlayer';

export type FriendsHistoryAccess = {
  list(cursor: string | null): Promise<FriendsConversationPage>;
  read(peerId: string, cursor: string | null): Promise<FriendsHistoryPage>;
  open?(peerId: string, cursor: string | null): Promise<FriendsOpenConversationPage>;
  resume?(): Promise<FriendsOpenConversationPage>;
  markRead?: NonNullable<NonNullable<Window['desktop']>['markFriendsConversationRead']>;
  setAlias?: NonNullable<NonNullable<Window['desktop']>['setFriendsContactAlias']>;
  setIdentityConfirmation?: NonNullable<NonNullable<Window['desktop']>['setFriendsContactIdentityConfirmation']>;
  setFavorite?: NonNullable<NonNullable<Window['desktop']>['setFriendsContactFavorite']>;
  setHidden?: NonNullable<NonNullable<Window['desktop']>['setFriendsContactHidden']>;
  saveDraft?: NonNullable<NonNullable<Window['desktop']>['saveFriendsDraft']>;
  send?: NonNullable<NonNullable<Window['desktop']>['sendFriendsConversation']>;
  alternateDevices?: FriendsAlternateDeviceAccess;
  alternateInvitations?: FriendsAlternateInvitationAccess;
  alternateSend?: {
    list: NonNullable<NonNullable<Window['desktop']>['listFriendsAlternateSendTarget']>;
    send: NonNullable<NonNullable<Window['desktop']>['sendFriendsAlternateText']>;
  };
  standbySend?: {
    list: NonNullable<NonNullable<Window['desktop']>['listFriendsStandbySendTarget']>;
    send: NonNullable<NonNullable<Window['desktop']>['sendFriendsStandbyText']>;
  };
  actOnInteractiveMessage?: NonNullable<NonNullable<Window['desktop']>['actOnFriendsInteractiveMessage']>;
  createInteractiveMessage?: NonNullable<NonNullable<Window['desktop']>['createFriendsInteractiveMessage']>;
  readDelivery?: NonNullable<NonNullable<Window['desktop']>['readFriendsDeliveryStatuses']>;
  readRelayDiagnostics?: NonNullable<NonNullable<Window['desktop']>['readFriendsRelayDiagnostics']>;
  readUpdates?: NonNullable<NonNullable<Window['desktop']>['readFriendsConversationUpdates']>;
  onActivity?(callback: () => void): () => void;
  search?: NonNullable<NonNullable<Window['desktop']>['searchFriendsHistory']>;
  removeMessage?: NonNullable<NonNullable<Window['desktop']>['removeFriendsHistoryMessage']>;
  clearHistory?: NonNullable<NonNullable<Window['desktop']>['clearFriendsHistory']>;
  copyText?: NonNullable<Window['desktop']>['copyFriendsMessageText'];
  saveAttachment?: NonNullable<Window['desktop']>['saveFriendsAttachment'];
  previewAttachment?: NonNullable<Window['desktop']>['previewFriendsAttachment'];
  downloadAttachment?: NonNullable<Window['desktop']>['requestFriendsAttachmentDownload'];
  queueAttachment?: NonNullable<Window['desktop']>['queueFriendsAttachment'];
  gallery?: FriendsGalleryAccess;
  retryAttachment?: NonNullable<Window['desktop']>['retryFriendsAttachment'];
  retryText?: (input: { peerId: string; messageId: string; token: string }) => Promise<{
    status: 'queued' | 'unavailable' | 'locked' | 'invalid-request';
  }>;
  restorePendingTextDraft?: NonNullable<Window['desktop']>['restoreFriendsPendingTextDraft'];
  mutateText?: NonNullable<Window['desktop']>['mutateFriendsText'];
  setSharedPin?: NonNullable<Window['desktop']>['setFriendsSharedPin'];
  readSharedPins?: NonNullable<Window['desktop']>['readFriendsSharedPins'];
  listSharedPins?: NonNullable<Window['desktop']>['listFriendsSharedPins'];
  setBookmark?: NonNullable<NonNullable<Window['desktop']>['setFriendsMessageBookmark']>;
  listBookmarks?: NonNullable<NonNullable<Window['desktop']>['listFriendsMessageBookmarks']>;
  notifications?: FriendsNotificationsAccess;
  typing?: FriendsTypingAccess;
  peerProfile?: FriendsPeerProfileAccess;
  relationship?: FriendsRelationshipAccess;
  initialize?(): Promise<FriendsStorageInitialization>;
  onClear(callback: () => void): () => void;
};

type Page = { cursor: string | null; status: 'loading' | 'ready' | 'error' | 'uninitialized' };
type ListView = Page & { kind: 'list'; peers: string[]; outgoingHistory?: true };
type HistoryView = Page & {
  kind: 'history' | 'conversation';
  peerId: string;
  alias?: string;
  favorite?: boolean;
  hidden?: boolean;
  draft?: string;
  draftToken?: string;
  restoredDraftId?: string;
  sendToken?: string;
  deliveryRouteMissing?: true;
  temporaryTextOnly?: true;
  attachmentToken?: string;
  canSendGallery?: true;
  canReply?: true;
  canInteract?: true;
  canCreateInteractive?: true;
  canMutateText?: true;
  canSharePins?: true;
  canReadSharedPins?: true;
  profileExchange?: true;
  identityConfirmed?: true;
  acceptanceQueued?: true;
  deliveryToken?: string;
  retryRoutesReady?: boolean;
  updateCursor?: string;
  awaitingTimeline?: string[];
  outgoingHistory?: true;
  items: Extract<FriendsHistoryPage, { status: 'ready' }>['items'];
  unreadFrom?: number;
  readToken?: string;
  liveReadToken?: string;
  searchTarget?: FriendsReplyTarget;
};
type View = ListView | HistoryView;
const deliveryPollDelayMs = 3000;
const deliveryPollLimit = 20;
const updateRetryDelayMs = 50;
const attachmentUpdateLimit = 20;
const nearLatestPixels = 12;
const historyJumpPageLimit = 4;
type AliasEditor = { draft: string; status: 'editing' | 'saving' | 'error' };
type ConversationPreference = 'favorite' | 'hidden';
type Removal = {
  target: { messageId: string; text: string; direction?: 'outgoing' } | null;
  status: 'confirm' | 'removing' | 'refreshing' | 'error';
};
type ReplyDraft = { peerId: string; draftToken: string; target: FriendsReplyTarget };
type AttachmentFeedback = { peerId: string; messageId: string; deliveryToken?: string; status: 'saving' | 'saved' | 'failed' | 'requesting' | 'request-failed' |
  'requesting-copy' | 'request-copy-failed' };
type AttachmentPreview = FriendsReplyTarget & { peerId: string } &
  ({ status: 'loading' | 'failed' } | { status: 'ready'; src: string; epoch: number });
type FriendsVisualSelection = FriendsReplyTarget & { peerId: string; viewKind: 'history' | 'conversation'; deliveryToken?: string;
  name: string; byteCount: number; mediaType: string; kind: 'image' | 'video'; trigger: HTMLButtonElement };
type FriendsVisualGallery = { items: FriendsVisualSelection[]; index: number };
const previewImageLimit = 16 * 1024 * 1024;
const previewVideoLimit = 50 * 1024 * 1024;
const previewImageTypes = new Set(['image/png', 'image/jpeg', 'image/webp']);
const thumbnailSourceLimit = 2 * 1024 * 1024;
const recentThumbnailLimit = 4;
let showSessionThumbnails = true;
type AttachmentRetryFeedback = { peerId: string; messageId: string; status: 'queued' | 'failed' };
type MessageMenu = { key: string; epoch: number; x: number; y: number; anchor: HTMLElement };
type HistoryItem = HistoryView['items'][number];
type ConfirmedHistoryPage = Extract<FriendsOpenConversationPage, { status: 'ready' }>;

function historyKey({ messageId, direction = 'incoming' }: { messageId: string; direction?: 'incoming' | 'outgoing' }) {
  return `${direction}:${messageId}`;
}

function attachmentGroupKey(item: HistoryItem) {
  const group = item.attachmentGroup;
  if (!item.attachment || !group || typeof group.groupId !== 'string' || !/^[a-f0-9]{64}(?![\s\S])/.test(group.groupId) ||
      !Number.isSafeInteger(group.count) || group.count < 2 || group.count > 10 ||
      !Number.isSafeInteger(group.index) || group.index < 0 || group.index >= group.count) return undefined;
  return `gallery:${item.direction ?? 'incoming'}:${group.groupId}`;
}

function groupHistoryAttachments(items: readonly HistoryItem[]) {
  const groups = new Map<string, HistoryItem[]>();
  for (const item of items) {
    const key = attachmentGroupKey(item);
    if (!key) continue;
    const group = groups.get(key);
    if (group) group.push(item);
    else groups.set(key, [item]);
  }
  for (const [key, items] of groups) {
    const count = items[0].attachmentGroup!.count;
    const indices = new Set<number>();
    for (const { attachmentGroup } of items) {
      if (attachmentGroup!.count !== count || indices.has(attachmentGroup!.index)) break;
      indices.add(attachmentGroup!.index);
    }
    if (indices.size !== items.length) groups.delete(key);
    else items.sort((left, right) => left.attachmentGroup!.index - right.attachmentGroup!.index);
  }
  return groups;
}

function galleryDeliveryNotice(items: readonly HistoryItem[]) {
  const statuses = items.flatMap(item => item.direction === 'outgoing' && item.galleryDelivery ? [item.galleryDelivery] : []);
  if (statuses.includes('audience-changed')) return 'Отправка галереи приостановлена: изменился состав устройств получателя.';
  if (statuses.includes('waiting')) return 'Галерея ожидает проверки возможности доставки.';
}

function canPreviewAttachment(item: HistoryItem | undefined) {
  const file = item?.attachment;
  if (!file || item.attachmentPreviewOnly || item.attachmentDownload !== undefined || !Number.isSafeInteger(file.bytes) || file.bytes <= 0) return false;
  if (isFriendsGIFFile(file.kind, file.mediaType, file.name)) return file.bytes <= maxLocalFriendsGIFBytes;
  return file.kind !== 'voice' && file.kind !== 'video' && file.bytes <= previewImageLimit &&
    (previewImageTypes.has(file.mediaType) || /\.(?:png|jpe?g|webp)$/i.test(file.name));
}

function videoAttachmentType(item: HistoryItem | undefined): FriendsVideoMediaType | undefined {
  const file = item?.attachment;
  if (!file || item.attachmentPreviewOnly || file.kind !== 'video' || item.attachmentDownload !== undefined ||
      !Number.isSafeInteger(file.bytes) || file.bytes < 1 || file.bytes > previewVideoLimit) return;
  if (file.mediaType === 'video/mp4' && /\.mp4$/i.test(file.name)) return 'video/mp4';
  if (file.mediaType === 'video/webm' && /\.webm$/i.test(file.name)) return 'video/webm';
}

function galleryMediaKind(item: HistoryItem | undefined) {
  return videoAttachmentType(item) ? 'video' as const
    : item?.attachment && canPreviewAttachment(item) && previewImageTypes.has(item.attachment.mediaType) ? 'image' as const : undefined;
}

function matchesVisualSelection(view: View | null, selection: FriendsVisualSelection) {
  if (!view || view.kind !== selection.viewKind || view.status !== 'ready' || view.peerId !== selection.peerId ||
      view.deliveryToken !== selection.deliveryToken) return false;
  const item = view.items.find(row => historyKey(row) === historyKey(selection));
  return !!item?.attachment && galleryMediaKind(item) === selection.kind && item.attachment.mediaType === selection.mediaType &&
    item.attachment.name === selection.name && item.attachment.bytes === selection.byteCount;
}

function releaseVideoSource(element: HTMLVideoElement | null) {
  if (!element?.hasAttribute('src')) return;
  element.pause();
  element.removeAttribute('src');
  element.load();
}

function voiceAttachmentType(item: HistoryItem | undefined): FriendsVoiceMediaType | undefined {
  const file = item?.attachment;
  if (!file || file.kind !== 'voice' || item.attachmentDownload !== undefined ||
      !Number.isSafeInteger(file.bytes) || file.bytes < 1 || file.bytes > friendsVoiceLimit) return;
  if (file.mediaType === 'audio/webm' && /\.webm$/i.test(file.name)) return 'audio/webm';
  if (file.mediaType === 'audio/ogg' && /\.ogg$/i.test(file.name)) return 'audio/ogg';
}

function FriendsVoiceAttachment({ mediaType, byteCount, loadPreview, onClear, disabled }: {
  mediaType: FriendsVoiceMediaType;
  byteCount: number;
  loadPreview(): Promise<FriendsAttachmentPreviewResult | { status: 'busy' }>;
  onClear: FriendsHistoryAccess['onClear'];
  disabled: boolean;
}) {
  const container = useRef<HTMLDivElement>(null);
  const objectUrl = useRef<string>(undefined);
  const active = useRef(false);
  useLayoutEffect(() => {
    active.current = true;
    const node = container.current;
    function retire() {
      active.current = false;
      const audio = node?.querySelector('audio');
      if (audio?.hasAttribute('src')) {
        audio.pause();
        audio.removeAttribute('src');
        audio.load();
      }
      if (objectUrl.current) {
        URL.revokeObjectURL(objectUrl.current);
        objectUrl.current = undefined;
      }
    }
    function visibilityChanged() { if (document.hidden) retire(); }
    const unsubscribe = onClear(retire);
    window.addEventListener('blur', retire);
    document.addEventListener('visibilitychange', visibilityChanged);
    return () => {
      retire();
      unsubscribe();
      window.removeEventListener('blur', retire);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [onClear]);

  async function load() {
    const current = () => active.current && !document.hidden && document.hasFocus();
    const failure = () => Error(t('Не удалось воспроизвести запись.'));
    if (!current()) throw failure();
    const result = await loadPreview();
    if (result.status !== 'ready' || !(result.bytes instanceof ArrayBuffer)) throw failure();
    const bytes = new Uint8Array(result.bytes);
    try {
      if (!current() || !('kind' in result) || result.kind !== 'voice' || result.mediaType !== mediaType ||
          bytes.byteLength !== byteCount || bytes.byteLength < 1 || bytes.byteLength > friendsVoiceLimit) throw failure();
      const src = URL.createObjectURL(new Blob([result.bytes], { type: result.mediaType }));
      if (objectUrl.current) URL.revokeObjectURL(objectUrl.current);
      objectUrl.current = src;
      return src;
    } finally {
      bytes.fill(0);
    }
  }

  return <div ref={container} className="chat-voice"><VoicePlayer load={load} disabled={disabled}/></div>;
}

function attachmentAvailability(item: HistoryItem | undefined, time: number) {
  const status = item?.attachmentDownload;
  const deadline = item?.attachmentExpiresAtMs;
  const expired = deadline !== undefined && Number.isSafeInteger(deadline) && deadline > 0 && time >= deadline;
  const requestDeadline = item?.attachmentRequestExpiresAtMs;
  if (status === 'recovering') {
    if (requestDeadline === undefined || time < requestDeadline) return 'recovering';
    return expired || deadline === undefined ? 'expired' : 'remote';
  }
  if (status && expired) return 'expired';
  if (status === 'queued' && requestDeadline !== undefined && time >= requestDeadline) return 'remote';
  return status;
}

function thumbnailKey(peerId: string, item: HistoryItem) {
  const file = item.attachment;
  if (!file || !Number.isSafeInteger(file.bytes) || file.bytes < 1) return null;
  const attachedThumbnail = item.attachmentThumbnailAvailable === true &&
    (file.kind === 'image' || file.kind === 'video');
  if (!attachedThumbnail && (item.attachmentDownload !== undefined || file.bytes > thumbnailSourceLimit ||
      !videoAttachmentType(item) && (file.kind !== 'image' || !previewImageTypes.has(file.mediaType)))) return null;
  return JSON.stringify([peerId, historyKey(item), file.name, file.bytes, file.mediaType, attachedThumbnail]);
}

function focusHistoryRow(row: HTMLElement | null) {
  row?.focus({ preventScroll: true });
  row?.scrollIntoView({ block: 'nearest' });
}

function FriendsReplyQuote({ reply, onOpen, attachmentName }: { reply: FriendsReplyPreview; onOpen?: () => void; attachmentName?: string }) {
  const text = reply.status === 'available'
    ? attachmentName ?? (reply.attachment ? reply.preview : messagePreview(reply.preview, t('Спойлер')))
    : t('Исходное сообщение уже недоступно.');
  const content = <><Icon name="reply" size={13}/><span className="chat-reply-text" dir="auto">{text}</span></>;
  return onOpen ? <button type="button" className="member-reply chat-reply-quote" aria-label={t('К исходному сообщению')}
    onClick={onOpen}>{content}</button> :
    <div className="chat-reply-quote">{content}</div>;
}

function listView(status: Page['status']): ListView {
  return { kind: 'list', peers: [], cursor: null, status };
}

type DeliveryStatus = FriendsOutgoingMessage['deliveryStatus'];

function isConfirmedDelivery(status?: DeliveryStatus): status is 'read' | 'device-delivered' {
  return status === 'device-delivered' || status === 'read';
}

function mergeConfirmedDelivery(previous?: DeliveryStatus, next?: DeliveryStatus, preserveTextOutcome = false): DeliveryStatus | undefined {
  if (previous === 'read' || next === 'read') return 'read';
  if (previous === 'device-delivered' || next === 'device-delivered') return 'device-delivered';
  if (preserveTextOutcome && (previous === 'delivery-uncertain' || next === 'delivery-uncertain')) return 'delivery-uncertain';
  return preserveTextOutcome && previous === 'relay-accepted' ? previous : next ?? previous;
}

function canRestoreOutgoingTextDraft(message: Pick<FriendsOutgoingMessage | FriendsArchivedOutgoingMessage, 'attachment' | 'interactive' | 'deliveryStatus' | 'canRestoreDraft'>) {
  return !message.attachment && !message.interactive && (message.deliveryStatus === 'authorization-required' ||
    ((message.deliveryStatus === 'expired' || message.deliveryStatus === 'queued') && message.canRestoreDraft === true));
}

type DeliveryDetails = Pick<FriendsOutgoingMessage,
  'waitingForDevices' | 'relayWasAccepted' | 'relayStorage' | 'canRetryText' | 'canRestoreDraft' | 'sending'>;

function mergeDeliveryDetails(deliveryStatus: DeliveryStatus, previous: DeliveryDetails & { deliveryStatus?: DeliveryStatus },
  next?: DeliveryDetails): DeliveryDetails {
  const waitingForDevices = deliveryStatus === 'queued' ? (next ?? previous).waitingForDevices : undefined;
  const relayWasAccepted = deliveryStatus === 'delivery-uncertain' &&
    (previous.deliveryStatus === 'relay-accepted' || previous.relayWasAccepted || next?.relayWasAccepted) ? true : undefined;
  const relayStorage = relayWasAccepted ? next?.relayStorage ?? previous.relayStorage : (next ?? previous).relayStorage;
  const canRestoreDraft = deliveryStatus === 'expired' || (deliveryStatus === 'queued' && waitingForDevices)
    ? (next ?? previous).canRestoreDraft : undefined;
  const sending = deliveryStatus === 'queued' && !waitingForDevices ? (next ?? previous).sending : undefined;
  return { waitingForDevices, relayWasAccepted, relayStorage, canRestoreDraft, sending,
    canRetryText: deliveryStatus === 'expired' && !canRestoreDraft ? (next ?? previous).canRetryText : undefined };
}

type GalleryPicker = FriendsGalleryAudience & { request: number; cleared?: true };

function updatedHistory(previous: HistoryView, page: Extract<FriendsHistoryPage, { status: 'ready' }>,
  confirmed?: ConfirmedHistoryPage): HistoryView {
  const firstPage = previous.cursor === null;
  const items = firstPage ? [] : previous.items;
  const seen = new Set(items.map(historyKey));
  return {
    ...previous, alias: confirmed?.alias, favorite: confirmed?.favorite, hidden: confirmed?.hidden,
    draftToken: firstPage ? confirmed?.draftToken : previous.draftToken,
    sendToken: firstPage ? confirmed?.sendToken : previous.sendToken,
    deliveryRouteMissing: firstPage ? confirmed?.deliveryRouteMissing : previous.deliveryRouteMissing,
    temporaryTextOnly: firstPage ? confirmed?.temporaryTextOnly : previous.temporaryTextOnly,
    attachmentToken: firstPage ? confirmed?.attachmentToken : previous.attachmentToken,
    canSendGallery: firstPage ? confirmed?.canSendGallery : previous.canSendGallery,
    canReply: firstPage ? confirmed?.canReply : previous.canReply,
    canInteract: firstPage ? confirmed?.canInteract : previous.canInteract,
    canCreateInteractive: firstPage ? confirmed?.canCreateInteractive : previous.canCreateInteractive,
    canMutateText: firstPage ? confirmed?.canMutateText : previous.canMutateText,
    canSharePins: firstPage ? confirmed?.canSharePins : previous.canSharePins,
    canReadSharedPins: firstPage ? confirmed?.canReadSharedPins : previous.canReadSharedPins,
    profileExchange: firstPage ? confirmed?.profileExchange : previous.profileExchange,
    identityConfirmed: firstPage ? confirmed?.identityConfirmed : previous.identityConfirmed,
    deliveryToken: firstPage ? confirmed?.deliveryToken : previous.deliveryToken,
    retryRoutesReady: firstPage ? undefined : previous.retryRoutesReady,
    updateCursor: firstPage ? confirmed?.updateCursor : previous.updateCursor,
    awaitingTimeline: firstPage ? undefined : previous.awaitingTimeline,
    outgoingHistory: page.outgoingHistory ?? previous.outgoingHistory,
    draft: firstPage ? (confirmed?.draftToken ? confirmed.draft : undefined) : previous.draft,
    unreadFrom: firstPage ? confirmed?.unreadFrom : previous.unreadFrom ?? confirmed?.unreadFrom,
    readToken: firstPage ? confirmed?.readToken : confirmed?.readToken ?? previous.readToken,
    liveReadToken: firstPage || confirmed?.readToken ? undefined : previous.liveReadToken,
    items: [...items, ...page.items.filter(item => !seen.has(historyKey(item)))],
    cursor: page.nextCursor, status: 'ready',
  };
}

type HistoryJumpPage = { page: Extract<FriendsHistoryPage, { status: 'ready' }>; confirmed?: ConfirmedHistoryPage };

function appendHistoryJump(view: HistoryView, pages: HistoryJumpPage[]): HistoryView {
  const updated = pages.reduce((current, { page, confirmed }) => updatedHistory(current, page, confirmed), view);
  // Browsing older history does not authorize acknowledging the newly loaded range.
  return { ...updated, readToken: view.readToken, liveReadToken: view.liveReadToken };
}

type RelayDiagnosticsScope = {
  peerId: string;
  draftToken: string;
  epoch: number;
  trigger: HTMLButtonElement;
  reading: boolean;
};
type PeerProfileScope = { peerId: string; epoch: number; trigger: HTMLButtonElement };

export function FriendsConversations({ list, read, open, resume, markRead, setAlias, setIdentityConfirmation, setFavorite, setHidden, saveDraft, send, alternateDevices, alternateInvitations, alternateSend, standbySend, readDelivery,
  readUpdates, readRelayDiagnostics, onActivity, search, actOnInteractiveMessage, createInteractiveMessage,
  removeMessage, clearHistory, copyText, saveAttachment, previewAttachment, downloadAttachment, queueAttachment, gallery, retryAttachment, retryText, restorePendingTextDraft, mutateText,
  setBookmark, listBookmarks, setSharedPin, readSharedPins, listSharedPins,
  notifications, typing, peerProfile, relationship, initialize, onClear, contacts,
  runConversationOperation, railSearchHost, railDirectoryHost, acceptedPeer, notificationTarget, onNotificationHandled, openRelayNodes }: FriendsHistoryAccess & {
  contacts?: FriendsDirectoryAccess;
  railSearchHost?: HTMLElement | null;
  railDirectoryHost?: HTMLElement | null;
  acceptedPeer?: string;
  notificationTarget?: { peerId: string; messageId: string };
  onNotificationHandled?(messageId: string): void;
  openRelayNodes?(): void;
  runConversationOperation<Result>(operation: () => Promise<Result>): Promise<Result>;
}) {
  const [view, setView] = useState<View | null>(null);
  const typingScope = view?.kind === 'conversation' && view.status === 'ready' && !view.deliveryRouteMissing &&
    !view.temporaryTextOnly ? view : undefined;
  const composerTyping = useFriendsTyping(typing, typingScope?.peerId, typingScope?.deliveryToken, onClear);
  const pinScope = view?.kind === 'conversation' && view.status === 'ready' &&
    (view.canSharePins || view.canReadSharedPins) ? view : undefined;
  const sharedPins = useFriendsSharedPins(readSharedPins, pinScope?.peerId, pinScope?.deliveryToken, pinScope?.items, onClear, onActivity);
  const [pinError, setPinError] = useState<string>();
  const [pinList, setPinList] = useState<{ peerId: string; token: string; trigger: HTMLButtonElement }>();
  const pinListOpen = pinList?.peerId === pinScope?.peerId && pinList?.token === pinScope?.deliveryToken ? pinList : undefined;
  const restorePinListFocus = useRef<HTMLButtonElement | null>(null);
  const [checkingResume, setCheckingResume] = useState(Boolean(open && (resume || acceptedPeer)));
  const openingAcceptedPeer = useRef(acceptedPeer);
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [hiddenOnly, setHiddenOnly] = useState(false);
  const [writingConversation, setWritingConversation] = useState(false);
  const [preferenceError, setPreferenceError] = useState<ConversationPreference | null>(null);
  const [aliasEditor, setAliasEditor] = useState<AliasEditor | null>(null);
  const [identityReview, setIdentityReview] = useState<{
    peerId: string; fingerprint: string; status: 'editing' | 'saving' | 'mismatch' | 'error';
  }>();
  const identityReviewTrigger = useRef<HTMLButtonElement>(null);
  const identityReviewInput = useRef<HTMLInputElement>(null);
  const restoreIdentityReviewFocus = useRef(false);
  const [searchDialog, setSearchDialog] = useState<{ peerId: string | null } | null>(null);
  const [removal, setRemoval] = useState<Removal | null>(null);
  const [textMutation, setTextMutation] = useState<{ token: string; messageId: string; action: 'edit' | 'delete'; text: string; failed?: true }>();
  const textMutationAnchor = useRef<HTMLElement | null>(null);
  const [immediateRemovalError, setImmediateRemovalError] = useState(false);
  const [replyDraft, setReplyDraft] = useState<ReplyDraft | null>(null);
  const [messageMenu, setMessageMenu] = useState<MessageMenu | null>(null);
  const [copyError, setCopyError] = useState(false);
  const [attachmentFeedback, setAttachmentFeedback] = useState<AttachmentFeedback | null>(null);
  const [attachmentTime, setAttachmentTime] = useState(Date.now);
  const [attachmentPreview, setAttachmentPreview] = useState<AttachmentPreview | null>(null);
  const [visualGallery, setVisualGallery] = useState<FriendsVisualGallery>();
  const visualSelection = visualGallery?.items[visualGallery.index];
  const activeVisual = useRef<FriendsVisualSelection>(undefined);
  const previewVideo = useRef<HTMLVideoElement | null>(null);
  const galleryImage = useRef<HTMLImageElement | null>(null);
  const galleryUrl = useRef<string>(undefined);
  const [showThumbnails, setShowThumbnails] = useState(() => showSessionThumbnails);
  const [attachmentRetryFeedback, setAttachmentRetryFeedback] = useState<AttachmentRetryFeedback | null>(null);
  const [textRetryFailure, setTextRetryFailure] = useState<{ token: string; messageId: string }>();
  const [draftRestoreFailure, setDraftRestoreFailure] = useState<{
    token: string; messageId: string; draftExists: boolean;
  }>();
  const draftRestoreGuard = useRef<FriendsDraftRestoreGuard>(undefined);
  const draftRestorePending = useRef(false);
  const draftRestoreJob = useRef<object>(undefined);
  const [interactiveFeedback, setInteractiveFeedback] = useState<{ token: string; key: string; status: 'pending' | 'failed' }>();
  const [interactiveEditor, setInteractiveEditor] = useState<{ token: string; kind: FriendsInteractiveCreation['kind'] }>();
  const interactivePending = useRef<string | undefined>(undefined);
  const [bookmarksOpen, setBookmarksOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const readReceipts = notifications?.readReceipts;
  const [alternatePicker, setAlternatePicker] = useState<{
    mode: 'outgoing' | 'incoming'; peerId: string; sendToken: string; epoch: number; trigger: HTMLButtonElement;
  }>();
  const [alternateNotice, setAlternateNotice] = useState<{ peerId: string; token: string; count: number }>();
  const [addressedTarget, setAddressedTarget] = useState<{ peerId: string; sendToken: string; targets: FriendsAddressedSendTarget[] }>();
  const refreshAddressedTarget = useRef<(() => Promise<void>) | undefined>(undefined);
  const readySendScope = useRef<{ peerId: string; token: string } | undefined>(undefined);
  const alternateProbe = useRef<{ scope: NonNullable<typeof readySendScope.current>; epoch: number;
    task: Promise<FriendsAlternateInvitationsResult> } | undefined>(undefined);
  const restoreAlternateFocus = useRef<HTMLButtonElement | null>(null);
  const [deliveryId, setDeliveryId] = useState<string | null>(null);
  const [relayDiagnostics, setRelayDiagnostics] = useState<{ scope: RelayDiagnosticsScope; result?: FriendsRelayDiagnosticsResult }>();
  const relayDiagnosticsScope = useRef<RelayDiagnosticsScope | undefined>(undefined);
  const restoreDiagnosticsFocus = useRef<HTMLButtonElement | null>(null);
  const [peerProfileDialog, setPeerProfileDialog] = useState<PeerProfileScope>();
  const peerProfileScope = useRef<PeerProfileScope | undefined>(undefined);
  const restorePeerProfileFocus = useRef<HTMLButtonElement | null>(null);
  const [relationshipAction, setRelationshipAction] = useState<RelationshipAction | null>(null);
  const [bookmarkError, setBookmarkError] = useState(false);
  const [searching, setSearching] = useState(false);
  const [readingContacts, setReadingContacts] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const archive = useRef<HTMLDivElement>(null);
  const restoreFocus = useRef(false);
  const aliasInput = useRef<HTMLInputElement>(null);
  const aliasTrigger = useRef<HTMLButtonElement | null>(null);
  const restoreAliasFocus = useRef(false);
  const searchTrigger = useRef<HTMLButtonElement | null>(null);
  const restoreSearchFocus = useRef(false);
  const removalTrigger = useRef<HTMLButtonElement | null>(null);
  const restoreRemovalFocus = useRef(false);
  const bookmarksTrigger = useRef<HTMLButtonElement | null>(null);
  const restoreBookmarksFocus = useRef(false);
  const notificationsTrigger = useRef<HTMLButtonElement | null>(null);
  const restoreNotificationsFocus = useRef(false);
  const deliveryTrigger = useRef<HTMLButtonElement | null>(null);
  const restoreRetryFocus = useRef<{ peerId: string; rowId: string; trigger: HTMLButtonElement } | null>(null);
  const previewImage = useRef<HTMLImageElement | null>(null);
  const previewObjectURL = useRef<string | null>(null);
  const previewEpoch = useRef(0);
  const relationshipTrigger = useRef<HTMLButtonElement | null>(null);
  const restoreRelationshipFocus = useRef(false);
  const request = useRef(0);
  const galleryPicker = useRef<GalleryPicker>(undefined);
  const pending = useRef(false);
  const writeInFlight = useRef(false);
  const searchInFlight = useRef(false);
  const directoryReads = useRef(0);
  const deliveryInFlight = useRef(false);
  const mounted = useRef(false);
  const liveView = useRef<View | null>(null);
  const liveEpoch = useRef(0);
  const liveScroll = useRef<{ container: HTMLElement; epoch: number; token: string; cursor: string } | null>(null);
  const id = useId();
  const timelineItems = view && view.kind !== 'list' ? new Map(view.items.map(item => [historyKey(item), item])) : undefined;
  const attachmentGroups = useMemo(() => groupHistoryAttachments(view && view.kind !== 'list' ? view.items : []), [view]);
  const screen = view?.kind;
  const editingAlias = aliasEditor !== null;
  const searchOpen = searchDialog !== null;
  const resultKey = view && view.kind !== 'list' && view.searchTarget ? historyKey(view.searchTarget) : undefined;
  const removalOpen = removal !== null;
  const listContacts = contacts?.list;
  const bindPreviewImage = useCallback((image: HTMLImageElement | null) => {
    if (previewImage.current !== image) previewImage.current?.removeAttribute('src');
    previewImage.current = image;
  }, []);
  const retireAttachmentPreview = useCallback(() => {
    previewEpoch.current++;
    previewImage.current?.removeAttribute('src');
    if (previewObjectURL.current) URL.revokeObjectURL(previewObjectURL.current);
    previewObjectURL.current = null;
  }, []);
  const clearAttachmentPreview = useCallback(() => {
    retireAttachmentPreview();
    setAttachmentPreview(null);
  }, [retireAttachmentPreview]);
  const bindVideo = useCallback((element: HTMLVideoElement | null) => {
    if (previewVideo.current !== element) releaseVideoSource(previewVideo.current);
    previewVideo.current = element;
  }, []);
  const bindGalleryImage = useCallback((element: HTMLImageElement | null) => {
    if (galleryImage.current !== element) galleryImage.current?.removeAttribute('src');
    galleryImage.current = element;
  }, []);
  const retireGalleryMedia = useCallback(() => {
    activeVisual.current = undefined;
    releaseVideoSource(previewVideo.current);
    galleryImage.current?.removeAttribute('src');
    if (galleryUrl.current) {
      URL.revokeObjectURL(galleryUrl.current);
      galleryUrl.current = undefined;
    }
  }, []);
  const clearGallery = useCallback(() => {
    retireGalleryMedia();
    setVisualGallery(undefined);
  }, [retireGalleryMedia]);
  const thumbnailConversation = view?.kind === 'conversation' && view.status === 'ready' ? view : null;
  const thumbnailPeerId = thumbnailConversation?.peerId;
  const thumbnailItems = thumbnailConversation?.items;
  const thumbnailRows = useMemo(() => {
    if (!thumbnailPeerId || !thumbnailItems) return [];
    const rows = [];
    for (const item of thumbnailItems) {
      if (item.attachmentGroup && item.attachmentThumbnailAvailable !== true) continue;
      const key = thumbnailKey(thumbnailPeerId, item);
      if (key) rows.push({ key, messageId: item.messageId, direction: item.direction ?? 'incoming' as const });
      if (rows.length === recentThumbnailLimit) break;
    }
    return rows;
  }, [thumbnailPeerId, thumbnailItems]);
  const { sources: thumbnails, clear: clearThumbnails, bindImage: bindThumbnail } = useFriendsAttachmentThumbnails({
    peerId: thumbnailPeerId, viewToken: thumbnailConversation?.deliveryToken, rows: thumbnailRows, preview: previewAttachment,
    enabled: showThumbnails, paused: !!visualSelection || attachmentPreview !== null && attachmentPreview.status !== 'failed',
  });

  const attachmentRows = view && view.kind !== 'list' && view.status === 'ready' ? view.items : undefined;
  useEffect(() => {
    if (!attachmentRows || document.hidden || !document.hasFocus()) return;
    let next = Infinity;
    for (const item of attachmentRows) {
      if (!item.attachment || !item.attachmentDownload || item.attachmentDownload === 'expired') continue;
      for (const deadline of [item.attachmentExpiresAtMs, item.attachmentRequestExpiresAtMs]) {
        if (deadline !== undefined && Number.isSafeInteger(deadline) && deadline > attachmentTime) next = Math.min(next, deadline);
      }
    }
    if (!Number.isFinite(next)) return;
    const timer = window.setTimeout(() => {
      setAttachmentTime(previous => Math.max(previous, Date.now()));
    }, Math.min(Math.max(1, next - Date.now()), 2_147_483_647));
    return () => window.clearTimeout(timer);
  }, [attachmentRows, attachmentTime]);

  useLayoutEffect(() => {
    if (attachmentPreview && (!previewAttachment || !view || view.kind === 'list' || view.peerId !== attachmentPreview.peerId ||
        !view.items.some(item => historyKey(item) === historyKey(attachmentPreview) && canPreviewAttachment(item)))) {
      clearAttachmentPreview();
    }
  }, [attachmentPreview, clearAttachmentPreview, previewAttachment, view]);
  useLayoutEffect(() => {
    if (visualSelection && (!previewAttachment || !matchesVisualSelection(view, visualSelection))) clearGallery();
  }, [visualSelection, clearGallery, previewAttachment, view]);
  useLayoutEffect(() => retireGalleryMedia, [retireGalleryMedia]);

  const canReply = !!(view?.kind === 'conversation' && view.status === 'ready' && !view.temporaryTextOnly && view.canReply && send &&
    view.sendToken && view.draftToken && saveDraft);
  const canCreateInteractive = Boolean(createInteractiveMessage && readUpdates && onActivity && view?.kind === 'conversation' &&
    view.status === 'ready' && !view.temporaryTextOnly && view.canCreateInteractive && view.deliveryToken && view.updateCursor);
  const editor = canCreateInteractive && view?.kind === 'conversation' && interactiveEditor?.token === view.deliveryToken ? interactiveEditor : undefined;
  const replyScope = canReply && view?.kind === 'conversation' && replyDraft?.peerId === view.peerId &&
    replyDraft.draftToken === view.draftToken ? replyDraft : null;
  const replyItem = replyScope && view?.kind === 'conversation'
    ? view.items.find(item => historyKey(item) === historyKey(replyScope.target)) : undefined;
  const deliveryMessage = view?.kind === 'conversation' && view.items.find(
    (item): item is FriendsOutgoingMessage => item.direction === 'outgoing' && !!item.deliveryStatus && item.messageId === deliveryId,
  );
  const deliveryPeer = view?.kind === 'conversation' && view.status === 'ready' ? view.peerId : undefined;
  const deliveryToken = deliveryPeer && view?.kind === 'conversation' ? view.deliveryToken : undefined;
  const updatePeer = view?.kind === 'conversation' && view.updateCursor &&
    (view.status === 'ready' || view.status === 'loading') ? view.peerId : undefined;
  const updateToken = updatePeer && view?.kind === 'conversation' ? view.deliveryToken : undefined;
  const watchedGalleries = new Set<string>();
  const pendingDeliveryIds = deliveryToken && view?.kind === 'conversation'
    ? view.items.filter(item => {
        if (item.direction !== 'outgoing') return false;
        const groupKey = item.galleryDelivery && attachmentGroupKey(item);
        if (groupKey && attachmentGroups.has(groupKey) && !watchedGalleries.has(groupKey)) {
          watchedGalleries.add(groupKey);
          return true;
        }
        return item.deliveryStatus === 'queued' || item.deliveryStatus === 'authorization-required' ||
          item.deliveryStatus === 'relay-accepted' || (item.deliveryStatus === 'expired' && item.canRetryText === true &&
            !view.temporaryTextOnly && !view.deliveryRouteMissing && Boolean(retryText));
      }).map(item => item.messageId).join(',') : '';
  const expiredDeliveryIds = deliveryToken && view?.kind === 'conversation'
    ? view.items.filter(item => item.direction === 'outgoing' && !item.attachment &&
        (item.deliveryStatus === 'expired' || item.deliveryStatus === 'delivery-uncertain')).map(item => item.messageId).join(',') : '';
  const clearMixed = !!view && view.kind !== 'list' && view.outgoingHistory === true;
  const clearHistoryLabel = view?.kind === 'conversation' && !clearMixed && view.items.some(item => item.direction === 'outgoing')
    ? 'Очистить входящие сообщения' : 'Очистить историю';

  const readContacts = useCallback(async (cursor: string | null, _hiddenOnly?: true, query?: string, onlineOnly?: true): Promise<FriendsDirectoryPage> => {
    if (!listContacts) return { status: 'unavailable' };
    directoryReads.current++;
    setReadingContacts(true);
    try {
      if (onlineOnly) return await listContacts(cursor, hiddenOnly || undefined, query, onlineOnly);
      if (query !== undefined) return await listContacts(cursor, hiddenOnly || undefined, query);
      return await (hiddenOnly ? listContacts(cursor, true) : listContacts(cursor));
    } finally {
      directoryReads.current--;
      if (mounted.current && directoryReads.current === 0) setReadingContacts(false);
    }
  }, [hiddenOnly, listContacts]);

  const finishDraftRestore = useCallback((job = draftRestoreJob.current) => {
    if (!job || draftRestoreJob.current !== job) return;
    draftRestoreJob.current = undefined;
    draftRestorePending.current = false;
    writeInFlight.current = false;
    setWritingConversation(false);
  }, []);

  useLayoutEffect(() => {
    let active = true;
    mounted.current = true;
    function clear() {
      finishDraftRestore();
      openingAcceptedPeer.current = undefined;
      const current = request.current++;
      const picker = galleryPicker.current;
      if (picker && (document.hidden || picker.request !== current)) galleryPicker.current = undefined;
      else if (picker) {
        picker.request = request.current;
        picker.cleared = true;
      }
      liveEpoch.current++;
      pending.current = false;
      restoreFocus.current = false;
      restoreAliasFocus.current = false;
      aliasTrigger.current = null;
      restoreSearchFocus.current = false;
      searchTrigger.current = null;
      restoreRemovalFocus.current = false;
      removalTrigger.current = null;
      restoreBookmarksFocus.current = false;
      bookmarksTrigger.current = null;
      restoreNotificationsFocus.current = false;
      notificationsTrigger.current = null;
      deliveryTrigger.current = null;
      restoreRelationshipFocus.current = false;
      relationshipTrigger.current = null;
      setCheckingResume(false);
      setAliasEditor(null);
      restoreIdentityReviewFocus.current = false;
      setIdentityReview(undefined);
      setPreferenceError(null);
      setSearchDialog(null);
      setRemoval(null);
      setTextMutation(undefined);
      setPinList(undefined);
      restorePinListFocus.current = null;
      textMutationAnchor.current = null;
      setImmediateRemovalError(false);
      setReplyDraft(null);
      setMessageMenu(null);
      setCopyError(false);
      setAttachmentFeedback(null);
      clearAttachmentPreview();
      clearGallery();
      clearThumbnails();
      setAttachmentRetryFeedback(null);
      setInteractiveFeedback(undefined);
      setInteractiveEditor(undefined);
      restoreRetryFocus.current = null;
      setBookmarksOpen(false);
      setNotificationsOpen(false);
      setAlternatePicker(undefined);
      setAlternateNotice(undefined);
      setAddressedTarget(undefined);
      restoreAlternateFocus.current = null;
      relayDiagnosticsScope.current = undefined;
      restoreDiagnosticsFocus.current = null;
      setRelayDiagnostics(undefined);
      peerProfileScope.current = undefined;
      restorePeerProfileFocus.current = null;
      setPeerProfileDialog(undefined);
      setDeliveryId(null);
      setRelationshipAction(null);
      setBookmarkError(false);
      setView(null);
    }
    function visibilityChanged() {
      if (document.hidden) clear();
    }
    const unsubscribe = onClear(clear);
    window.addEventListener('blur', clear);
    document.addEventListener('visibilitychange', visibilityChanged);
    if (open && (resume || openingAcceptedPeer.current)) {
      const current = ++request.current;
      queueMicrotask(async () => {
        if (!active || current !== request.current) return;
        try {
          const peerId = openingAcceptedPeer.current;
          openingAcceptedPeer.current = undefined;
          if (document.hidden || !document.hasFocus()) return;
          const page = peerId ? await open(peerId, null) : await resume?.();
          if (current === request.current && !document.hidden && document.hasFocus() &&
              page?.status === 'ready' && (!peerId || page.peerId === peerId)) {
            setView(updatedHistory({ kind: 'conversation', peerId: page.peerId, items: [], cursor: null, status: 'loading',
              ...(peerId && { acceptanceQueued: true }) }, page, page));
          }
        } catch {
          // A failed resume leaves Friends available.
        } finally {
          if (current === request.current) setCheckingResume(false);
        }
      });
    }
    return () => {
      active = false;
      mounted.current = false;
      request.current++;
      pending.current = false;
      finishDraftRestore();
      unsubscribe();
      window.removeEventListener('blur', clear);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [clearAttachmentPreview, clearThumbnails, clearGallery, finishDraftRestore, onClear, open, resume]);

  useLayoutEffect(() => {
    if (screen) heading.current?.focus();
    else if (restoreFocus.current) archive.current?.querySelector('button')?.focus();
    restoreFocus.current = false;
  }, [screen]);

  useEffect(() => {
    if (editingAlias) {
      aliasInput.current?.focus();
    } else {
      if (restoreAliasFocus.current) aliasTrigger.current?.focus();
      restoreAliasFocus.current = false;
      aliasTrigger.current = null;
    }
  }, [editingAlias]);

  const reviewingIdentity = Boolean(identityReview);
  useEffect(() => {
    if (reviewingIdentity) identityReviewInput.current?.focus();
    else {
      if (restoreIdentityReviewFocus.current) identityReviewTrigger.current?.focus();
      restoreIdentityReviewFocus.current = false;
      identityReviewTrigger.current = null;
    }
  }, [reviewingIdentity]);

  useEffect(() => {
    if (searchOpen) return;
    if (restoreSearchFocus.current) searchTrigger.current?.focus();
    restoreSearchFocus.current = false;
    searchTrigger.current = null;
  }, [searchOpen]);

  useEffect(() => {
    if (!resultKey || searchOpen || bookmarksOpen || pinListOpen || !view || view.kind === 'list' || view.status !== 'ready' ||
        document.hidden || !document.hasFocus()) return;
    const row = document.getElementById(`${id}-${resultKey}`);
    if (!row) return;
    focusHistoryRow(row);
    setView(previous => previous && previous.kind !== 'list' && previous.peerId === view.peerId &&
      previous.searchTarget === view.searchTarget ? { ...previous, searchTarget: undefined } : previous);
  }, [bookmarksOpen, id, pinListOpen, resultKey, searchOpen, view]);

  useEffect(() => {
    if (removalOpen) return;
    if (restoreRemovalFocus.current) {
      if (removalTrigger.current?.isConnected) removalTrigger.current.focus();
      else heading.current?.focus();
    }
    restoreRemovalFocus.current = false;
    removalTrigger.current = null;
  }, [removalOpen]);

  useEffect(() => {
    if (bookmarksOpen) return;
    if (restoreBookmarksFocus.current) bookmarksTrigger.current?.focus();
    restoreBookmarksFocus.current = false;
    bookmarksTrigger.current = null;
  }, [bookmarksOpen]);

  useEffect(() => {
    if (pinListOpen) return;
    const trigger = restorePinListFocus.current;
    restorePinListFocus.current = null;
    if (trigger?.isConnected && !document.hidden && document.hasFocus()) trigger.focus();
  }, [pinListOpen]);

  useEffect(() => {
    if (notificationsOpen) return;
    if (restoreNotificationsFocus.current) notificationsTrigger.current?.focus();
    restoreNotificationsFocus.current = false;
    notificationsTrigger.current = null;
  }, [notificationsOpen]);

  useEffect(() => {
    if (relationshipAction) return;
    if (restoreRelationshipFocus.current) relationshipTrigger.current?.focus();
    restoreRelationshipFocus.current = false;
    relationshipTrigger.current = null;
  }, [relationshipAction]);

  useEffect(() => {
    if (deliveryId !== null) return;
    deliveryTrigger.current?.focus();
    deliveryTrigger.current = null;
  }, [deliveryId]);

  useLayoutEffect(() => {
    const restore = restoreRetryFocus.current;
    if (!restore) return;
    restoreRetryFocus.current = null;
    if (view?.kind !== 'conversation' || view.peerId !== restore.peerId || restore.trigger.isConnected ||
        document.activeElement !== document.body || document.hidden || !document.hasFocus()) return;
    const target = document.getElementById(restore.rowId)?.querySelector<HTMLButtonElement>('.friends-delivery-indicator') ??
      archive.current?.querySelector<HTMLTextAreaElement>('.friends-draft-editor textarea');
    target?.focus({ preventScroll: true });
  }, [view]);

  useEffect(() => {
    if (!readDelivery || !deliveryPeer || !deliveryToken || (!pendingDeliveryIds && !expiredDeliveryIds)) return;
    const query = (batch: string[]) => readDelivery(deliveryPeer, deliveryToken, batch);
    const ids = pendingDeliveryIds ? pendingDeliveryIds.split(',') : [];
    const expired = expiredDeliveryIds ? expiredDeliveryIds.split(',') : [];
    const foreground = () => !document.hidden && document.hasFocus();
    let active = true;
    let next = 0;
    let expiredNext = 0;
    let activityRevision = 0;
    let timer: number;
    function clearSending(batch: string[], epoch: number) {
      setView(previous => {
        if (!active || !foreground() || epoch !== request.current || previous?.kind !== 'conversation' ||
            previous.peerId !== deliveryPeer || previous.deliveryToken !== deliveryToken) return previous;
        const items = previous.items.map(item => item.direction === 'outgoing' && item.sending && batch.includes(item.messageId)
          ? { ...item, sending: undefined } : item);
        return items.some((item, index) => item !== previous.items[index]) ? { ...previous, items } : previous;
      });
    }
    async function refresh() {
      if (!active || !foreground()) return;
      if (!deliveryInFlight.current && !pending.current && !writeInFlight.current && !searchInFlight.current) {
        const recovering = expiredNext < expired.length;
        const activity = activityRevision;
        const count = Math.min(deliveryPollLimit, ids.length);
        const batch = recovering ? expired.slice(expiredNext, expiredNext + deliveryPollLimit)
          : Array.from({ length: count }, (_, offset) => ids[(next + offset) % ids.length]);
        if (!batch.length) return;
        const epoch = request.current;
        deliveryInFlight.current = true;
        let busy = false;
        try {
          const reply = await query(batch);
          if (!active || !foreground()) return;
          busy = reply.status === 'busy';
          if (!busy && reply.status !== 'ready') clearSending(batch, epoch);
          if (reply.status === 'locked' || reply.status === 'identity-required' ||
              reply.status === 'invalid-request' || reply.status === 'none') return;
          if (reply.status === 'ready' && epoch === request.current) {
            if (!recovering) next = (next + count) % ids.length;
            const requested = new Set(batch);
            const statuses = new Map(reply.items.filter(item => requested.has(item.messageId))
              .map(item => [item.messageId, item]));
            setView(previous => {
              if (!active || !foreground() || previous?.kind !== 'conversation' ||
                  previous.peerId !== deliveryPeer || previous.deliveryToken !== deliveryToken) return previous;
              let changed = false;
              const groups = groupHistoryAttachments(previous.items);
              const groupStatuses = new Map<string, FriendsGalleryDelivery | undefined>();
              for (const [groupKey, members] of groups) {
                const fact = members.map(member => statuses.get(member.messageId)).find(Boolean);
                if (members[0].direction === 'outgoing' && fact) groupStatuses.set(groupKey, fact.galleryDelivery);
              }
              const items = previous.items.map(item => {
                const fact = statuses.get(item.messageId);
                if (item.direction !== 'outgoing' || !item.deliveryStatus || (fact && recovering && !isConfirmedDelivery(fact.deliveryStatus) &&
                    fact.deliveryStatus !== 'relay-accepted' && fact.deliveryStatus !== 'delivery-uncertain' &&
                    (fact.deliveryStatus !== 'expired' || item.deliveryStatus !== 'expired'))) return item;
                const deliveryStatus = mergeConfirmedDelivery(item.deliveryStatus, fact?.deliveryStatus, !item.attachment);
                if (!deliveryStatus) return item;
                const details = mergeDeliveryDetails(deliveryStatus, item, fact);
                if (!fact && requested.has(item.messageId)) details.sending = undefined;
                const groupKey = attachmentGroupKey(item);
                const galleryDelivery = groupKey && groupStatuses.has(groupKey) ? groupStatuses.get(groupKey) : item.galleryDelivery;
                if (item.deliveryStatus === deliveryStatus && item.canRetryText === details.canRetryText &&
                    item.canRestoreDraft === details.canRestoreDraft && item.sending === details.sending &&
                    item.galleryDelivery === galleryDelivery && item.relayStorage === details.relayStorage &&
                    item.waitingForDevices === details.waitingForDevices && item.relayWasAccepted === details.relayWasAccepted) return item;
                changed = true;
                return { ...item, ...details, deliveryStatus, galleryDelivery };
              });
              const retryRoutesReady = reply.retryRoutesReady ?? previous.retryRoutesReady;
              return changed || retryRoutesReady !== previous.retryRoutesReady
                ? { ...previous, items, retryRoutesReady } : previous;
            });
          }
        } catch {
          clearSending(batch, epoch);
        } finally {
          if (recovering && !busy && activity === activityRevision) expiredNext += batch.length;
          deliveryInFlight.current = false;
        }
      }
      if (active && foreground() && (ids.length || expiredNext < expired.length)) {
        window.clearTimeout(timer);
        timer = window.setTimeout(refresh, deliveryPollDelayMs);
      }
    }
    function refreshAfterActivity() {
      if (!active || !foreground()) return;
      activityRevision++;
      expiredNext = 0;
      window.clearTimeout(timer);
      timer = window.setTimeout(refresh, 0);
    }
    const unsubscribe = onActivity?.(refreshAfterActivity);
    window.addEventListener('focus', refreshAfterActivity);
    timer = window.setTimeout(refresh, deliveryPollDelayMs);
    return () => {
      active = false;
      unsubscribe?.();
      window.removeEventListener('focus', refreshAfterActivity);
      window.clearTimeout(timer);
    };
  }, [deliveryPeer, deliveryToken, expiredDeliveryIds, onActivity, pendingDeliveryIds, readDelivery]);

  const dismissNotifications = useCallback(() => {
    restoreNotificationsFocus.current = false;
    notificationsTrigger.current = null;
    setNotificationsOpen(false);
  }, []);

  const closeGalleryAudience = gallery?.close;
  const leaveGalleryAudience = useCallback(() => {
    const picker = galleryPicker.current;
    galleryPicker.current = undefined;
    const selected = liveView.current;
    const audience = selected?.kind === 'conversation' && selected.canSendGallery && selected.attachmentToken
      ? { peerId: selected.peerId, token: selected.attachmentToken }
      : picker && { peerId: picker.peerId, token: picker.token };
    if (audience) void closeGalleryAudience?.(audience).catch(() => {});
  }, [closeGalleryAudience]);

  useLayoutEffect(() => leaveGalleryAudience, [leaveGalleryAudience]);

  const close = useCallback(() => {
    finishDraftRestore();
    leaveGalleryAudience();
    request.current++;
    liveEpoch.current++;
    pending.current = false;
    restoreFocus.current = true;
    restoreAliasFocus.current = false;
    restoreSearchFocus.current = false;
    restoreRemovalFocus.current = false;
    restoreBookmarksFocus.current = false;
    restoreNotificationsFocus.current = false;
    restoreRelationshipFocus.current = false;
    setAliasEditor(null);
    restoreIdentityReviewFocus.current = false;
    setIdentityReview(undefined);
    setPreferenceError(null);
    setSearchDialog(null);
    setRemoval(null);
    setTextMutation(undefined);
    textMutationAnchor.current = null;
    setImmediateRemovalError(false);
    setReplyDraft(null);
    setMessageMenu(null);
    setCopyError(false);
    setAttachmentFeedback(null);
    clearAttachmentPreview();
    clearGallery();
    clearThumbnails();
    setAttachmentRetryFeedback(null);
    setInteractiveFeedback(undefined);
    setInteractiveEditor(undefined);
    restoreRetryFocus.current = null;
    setBookmarksOpen(false);
    setNotificationsOpen(false);
    setAlternatePicker(undefined);
    setAlternateNotice(undefined);
    setAddressedTarget(undefined);
    restoreAlternateFocus.current = null;
    relayDiagnosticsScope.current = undefined;
    restoreDiagnosticsFocus.current = null;
    setRelayDiagnostics(undefined);
    peerProfileScope.current = undefined;
    restorePeerProfileFocus.current = null;
    setPeerProfileDialog(undefined);
    deliveryTrigger.current = null;
    setDeliveryId(null);
    setRelationshipAction(null);
    setBookmarkError(false);
    setView(null);
  }, [clearAttachmentPreview, clearThumbnails, clearGallery, finishDraftRestore, leaveGalleryAudience]);

  useLayoutEffect(() => {
    liveView.current = view;
    const follow = liveScroll.current;
    if (!follow) return;
    if (view?.kind !== 'conversation' || view.deliveryToken !== follow.token || request.current !== follow.epoch) {
      liveScroll.current = null;
    } else if (view.updateCursor === follow.cursor) {
      liveScroll.current = null;
      if (follow.container.isConnected) follow.container.scrollTop = follow.container.scrollHeight;
    }
  }, [view]);

  useEffect(() => {
    if (!readUpdates || !onActivity || !updatePeer || !updateToken) return;
    const token = updateToken;
    const query = (cursor: string, attachments: string[]) => attachments.length
      ? readUpdates(updatePeer, token, cursor, attachments)
      : readUpdates(updatePeer, token, cursor);
    const foreground = () => !document.hidden && document.hasFocus();
    const isCurrent = (candidate: View | null): candidate is HistoryView => candidate?.kind === 'conversation' &&
      candidate.peerId === updatePeer && candidate.deliveryToken === updateToken;
    let active = true;
    let wanted = false;
    let running = false;
    let timer: number | undefined;
    let waitingForCommit: { cursor: string; epoch: number } | undefined;
    let checkedAttachments = new Set<string>();

    function schedule(delay = 0) {
      if (!active || (!wanted && !waitingForCommit) || running || timer !== undefined || !foreground()) return;
      timer = window.setTimeout(refresh, delay);
    }

    async function refresh() {
      timer = undefined;
      const snapshot = liveView.current;
      if (!active || !foreground() || !isCurrent(snapshot) || !snapshot.updateCursor) return;
      if (waitingForCommit) {
        if (snapshot.updateCursor === waitingForCommit.cursor) {
          if (request.current === waitingForCommit.epoch) { schedule(updateRetryDelayMs); return; }
          wanted = true;
        }
        waitingForCommit = undefined;
      }
      if (!wanted) return;
      if (snapshot.status !== 'ready' || pending.current || writeInFlight.current || searchInFlight.current) {
        schedule(updateRetryDelayMs);
        return;
      }
      const cursor = snapshot.updateCursor;
      const scopeEpoch = liveEpoch.current;
      const checked = checkedAttachments;
      const attachments = [...new Set(snapshot.items.filter(item => item.direction !== 'outgoing' && item.attachment &&
        item.attachmentDownload !== undefined && !checked.has(item.messageId)).map(item => item.messageId))];
      const attachmentBatch = attachments.slice(0, attachmentUpdateLimit);
      wanted = false;
      running = true;
      try {
        const reply = await query(cursor, attachmentBatch);
        if (!active || scopeEpoch !== liveEpoch.current || !foreground() || !isCurrent(liveView.current)) return;
        if (pending.current || writeInFlight.current || searchInFlight.current || reply.status === 'busy') {
          wanted = true;
        } else if (reply.status === 'ready') {
          const epoch = request.current;
          waitingForCommit = reply.updateCursor === cursor ? undefined : { cursor, epoch };
          for (const messageId of attachmentBatch) checked.add(messageId);
          wanted ||= attachments.length > attachmentBatch.length;
          wanted ||= reply.hasMore && reply.updateCursor !== cursor;
          const removed = new Set(reply.removedTextMessages?.map(historyKey));
          const updatedItems = new Map(reply.items.filter(item => !removed.has(historyKey(item))).map(item => [historyKey(item), item]));
          const changedItems = new Map(reply.changedItems?.map(item => [historyKey(item), item]));
          const container = updatedItems.size ? archive.current?.closest<HTMLElement>('.friends-workspace, .home-screen') : null;
          if (container && container.scrollHeight - container.clientHeight - container.scrollTop <= nearLatestPixels) {
            liveScroll.current = { container, epoch, token, cursor: reply.updateCursor };
          }
          setView(previous => {
            if (!active || !foreground() || !isCurrent(previous) || previous.updateCursor !== cursor || previous.status !== 'ready' ||
                request.current !== epoch || liveEpoch.current !== scopeEpoch) return previous;
            const readProgress = { unreadFrom: reply.unreadFrom ?? previous.unreadFrom,
              readToken: reply.readToken ?? previous.readToken, liveReadToken: reply.readToken ?? previous.liveReadToken };
            const items = changedItems.size || removed.size ? previous.items.filter(item => !removed.has(historyKey(item))).map(item => {
              const changed = changedItems.get(historyKey(item));
              const reference = item.replyTo;
              const quoted = reference && changedItems.get(historyKey(reference));
              const replyTo = reference && removed.has(historyKey(reference))
                ? { messageId: reference.messageId, direction: reference.direction, status: 'unavailable' as const }
                : reference?.status === 'available' && quoted?.edited && !quoted.attachment
                  ? { ...reference, preview: messageQuotePreview(quoted.text) } : reference;
              if (!changed) return replyTo !== reference ? { ...item, replyTo } : item;
              const status = item.direction === 'outgoing' && changed.direction === 'outgoing'
                ? mergeConfirmedDelivery(item.deliveryStatus, changed.deliveryStatus, !item.attachment) : undefined;
              const delivery = status && item.direction === 'outgoing' && changed.direction === 'outgoing'
                ? { deliveryStatus: status, ...mergeDeliveryDetails(status, item, changed) } : {};
              if (item.attachment && changed.attachment) {
                const attachment = { ...delivery, attachmentDownload: changed.attachmentDownload, attachmentExpiresAtMs: changed.attachmentExpiresAtMs,
                  attachmentRequestExpiresAtMs: changed.attachmentRequestExpiresAtMs,
                  attachmentRecoveryAvailable: changed.attachmentRecoveryAvailable,
                  attachmentThumbnailAvailable: changed.attachmentThumbnailAvailable };
                if (item.direction === 'outgoing' && item.deliveryStatus && changed.direction === 'outgoing' && changed.attachmentGroup) {
                  return { ...item, ...attachment, galleryDelivery: changed.galleryDelivery };
                }
                return { ...item, ...attachment };
              }
              return { ...item, ...delivery, replyTo, interactive: changed.interactive,
                ...(changed.edited && { text: changed.text, edited: changed.edited }) };
            }) : previous.items;
            if (updatedItems.size === 0) return { ...previous, items, updateCursor: reply.updateCursor, ...readProgress };
            const optimistic = new Set(previous.awaitingTimeline);
            const known = new Set(items.map(historyKey));
            const additions = new Map([...updatedItems].filter(([key]) => optimistic.has(key) || !known.has(key)));
            const ahead = [...optimistic].filter(key => !additions.has(key));
            const remaining = items.filter(item => !additions.has(historyKey(item)));
            const aheadKeys = new Set(ahead);
            const outgoing = new Map(items.flatMap(item => item.direction === 'outgoing' && item.deliveryStatus
              ? [[historyKey(item), item] as const] : []));
            const reconciled = [...additions].map(([key, item]) => {
              const prior = outgoing.get(key);
              if (item.direction !== 'outgoing' || !prior) return item;
              const deliveryStatus = mergeConfirmedDelivery(prior.deliveryStatus, item.deliveryStatus, !prior.attachment);
              return deliveryStatus ? { ...item, ...mergeDeliveryDetails(deliveryStatus, prior, item), deliveryStatus } : item;
            });
            return { ...previous, updateCursor: reply.updateCursor, awaitingTimeline: ahead, ...readProgress,
              items: [...remaining.filter(item => aheadKeys.has(historyKey(item))), ...reconciled,
                ...remaining.filter(item => !aheadKeys.has(historyKey(item)))] };
          });
        } else if (reply.status === 'locked' || reply.status === 'identity-required' || reply.status === 'none') {
          active = false;
          close();
        } else if (reply.status === 'invalid-request') {
          active = false;
        }
      } catch {
        // The next change can retry without losing the current timeline.
      } finally {
        running = false;
        schedule(updateRetryDelayMs);
      }
    }

    function wake() {
      checkedAttachments = new Set();
      wanted = true;
      schedule();
    }
    const unsubscribe = onActivity(wake);
    wake();
    return () => { active = false; window.clearTimeout(timer); unsubscribe(); };
  }, [close, onActivity, readUpdates, updatePeer, updateToken]);

  useEffect(() => {
    if (!markRead || writingConversation || editingAlias || identityReview || searchOpen || searching || removalOpen || bookmarksOpen || pinListOpen || notificationsOpen || deliveryId || relationshipAction || visualGallery ||
        view?.kind !== 'conversation' || view.status !== 'ready' ||
        !view.readToken || view.unreadFrom === undefined || !view.items.some(item => item.sequence === view.unreadFrom)) return;
    const currentView = view;
    const submitRead = markRead;
    const token = view.readToken;
    const current = request.current;
    const liveOnly = token === view.liveReadToken;
    const scroller = liveOnly ? archive.current?.closest<HTMLElement>('.friends-workspace, .home-screen') : null;
    let frame: number | undefined;
    let modalObserver: MutationObserver | undefined;
    async function applyRead() {
      frame = undefined;
      if (current !== request.current || liveView.current !== currentView || pending.current || writeInFlight.current || searchInFlight.current ||
          document.hidden || !document.hasFocus()) return;
      if (activeVisual.current) return;
      const coveringDialog = document.querySelector('dialog:modal');
      if (coveringDialog) {
        if (!modalObserver) {
          // A React modal can be removed before its native close event reaches the document.
          modalObserver = new MutationObserver(() => {
            if (coveringDialog.isConnected && coveringDialog.matches(':modal')) return;
            modalObserver?.disconnect();
            modalObserver = undefined;
            scheduleRead();
          });
          modalObserver.observe(document.documentElement, { subtree: true, childList: true, attributes: true, attributeFilter: ['open'] });
        }
        return;
      }
      if (liveOnly && (!scroller || scroller.scrollHeight - scroller.clientHeight - scroller.scrollTop > nearLatestPixels)) return;
      pending.current = true;
      writeInFlight.current = true;
      setWritingConversation(true);
      try {
        const result = await submitRead(token);
        if (current === request.current &&
            (result.status === 'none' || result.status === 'locked' || result.status === 'identity-required')) close();
      } catch {
        // The stored unread count is authoritative when the write fails.
      } finally {
        writeInFlight.current = false;
        if (mounted.current) setWritingConversation(false);
        if (current === request.current) {
          pending.current = false;
          setView(previous => previous === currentView ? { ...currentView, readToken: undefined, liveReadToken: undefined } : previous);
        }
      }
    }
    function scheduleRead() {
      if (frame === undefined) frame = requestAnimationFrame(applyRead);
    }
    scheduleRead();
    scroller?.addEventListener('scroll', scheduleRead, { passive: true });
    return () => {
      if (frame !== undefined) cancelAnimationFrame(frame);
      modalObserver?.disconnect();
      scroller?.removeEventListener('scroll', scheduleRead);
    };
  }, [bookmarksOpen, close, deliveryId, editingAlias, identityReview, markRead, notificationsOpen, pinListOpen, relationshipAction, removalOpen, searchOpen, searching, view, visualGallery, writingConversation]);

  async function load(next: View, provision?: FriendsHistoryAccess['initialize']) {
    if (pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
    const selected = liveView.current;
    if ((selected?.kind === 'conversation' && (next.kind !== 'conversation' || next.peerId !== selected.peerId)) ||
        (galleryPicker.current && (next.kind !== 'conversation' || next.peerId !== galleryPicker.current.peerId))) leaveGalleryAudience();
    clearGallery();
    pending.current = true;
    const current = ++request.current;
    setIdentityReview(undefined);
    setImmediateRemovalError(false);
    setMessageMenu(null);
    setCopyError(false);
    if (next.kind !== 'conversation' || next.cursor === null) {
      setReplyDraft(null);
      setTextMutation(undefined);
      textMutationAnchor.current = null;
      clearAttachmentPreview();
    }
    setView({ ...next, status: 'loading' });

    function mayDisplay() {
      if (current !== request.current) return false;
      if (document.hidden || !document.hasFocus()) {
        setView(null);
        return false;
      }
      return true;
    }

    function showFailure(status: Exclude<FriendsHistoryPage, { status: 'ready' }>['status']) {
      if (status === 'locked') setView(null);
      else if (status === 'identity-required') close();
      else if (status === 'busy') setView({ ...next, status: 'error' });
      else if (next.kind === 'conversation') setView({ ...next, alias: undefined, items: [], cursor: null, status: 'error' });
      else setView(listView(status === 'storage-uninitialized' && initialize ? 'uninitialized' : 'error'));
    }

    try {
      if (provision) {
        const result = await provision();
        if (!mayDisplay()) return;
        if (result.status !== 'initialized') {
          showFailure(result.status);
          return;
        }
      }
      if (next.kind === 'list') {
        const page = await list(next.cursor);
        if (!mayDisplay()) return;
        if (page.status !== 'ready') {
          showFailure(page.status);
          return;
        }
        setView({ kind: 'list', peers: [...new Set([...next.peers, ...page.peers])], outgoingHistory: page.outgoingHistory,
          cursor: page.nextCursor, status: 'ready' });
      } else {
        const confirmedPage = next.kind === 'conversation' ? await open?.(next.peerId, next.cursor) : undefined;
        const page = next.kind === 'conversation' ? confirmedPage : await read(next.peerId, next.cursor);
        if (!mayDisplay()) return;
        const confirmed = confirmedPage?.status === 'ready' ? confirmedPage : undefined;
        if (!page || page.status === 'none' || (confirmed && confirmed.peerId !== next.peerId)) {
          close();
          return;
        }
        if (page.status !== 'ready') {
          showFailure(page.status);
          return;
        }
        const history = updatedHistory(next, page, confirmed);
        if (next.cursor === null && next.searchTarget) {
          const result = await readHistoryJump(history, next.searchTarget, mayDisplay);
          if (!mayDisplay()) return;
          if (result.status !== 'ready') {
            close();
            return;
          }
          setView(appendHistoryJump(history, result.pages));
        } else {
          setView(history);
        }
      }
    } catch {
      if (mayDisplay()) showFailure('unavailable');
    } finally {
      if (current === request.current) pending.current = false;
    }
  }

  useEffect(() => {
    if (!notificationTarget || !open || pending.current || writeInFlight.current || searchInFlight.current ||
        document.hidden || !document.hasFocus()) return;
    const { peerId, messageId } = notificationTarget;
    onNotificationHandled?.(messageId);
    setCheckingResume(false);
    const target = { messageId, direction: 'incoming' as const };
    const same = view?.kind === 'conversation' && view.status === 'ready' && view.peerId === peerId ? view : undefined;
    if (same?.items.some(item => historyKey(item) === historyKey(target))) {
      openHistoryMessage(target);
    } else {
      // The toast can arrive before the current conversation receives its next live update.
      void load({ ...same, kind: 'conversation', peerId, searchTarget: target, items: same?.items ?? [],
        cursor: null, status: 'loading' });
    }
  }, [notificationTarget, onNotificationHandled, open, searching, view?.status, writingConversation]);

  function showList() {
    void load(listView('loading'));
  }

  function openSearch(button: HTMLButtonElement, peerId: string | null) {
    if (checkingResume || pending.current || writeInFlight.current || searchInFlight.current || directoryReads.current ||
        document.hidden || !document.hasFocus()) return;
    searchTrigger.current = button;
    setSearchDialog({ peerId });
  }

  function closeSearch() {
    restoreSearchFocus.current = true;
    setSearchDialog(null);
  }

  function openSearchResult({ peerId, messageId, direction }: FriendsHistorySearchTarget) {
    if (!searchDialog || (searchDialog.peerId !== null && searchDialog.peerId !== peerId) ||
        pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
    const searchTarget = { messageId, direction };
    if (view && view.kind !== 'list' && view.status === 'ready' && view.peerId === peerId) {
      openHistoryMessage(searchTarget, paging => {
        restoreSearchFocus.current = paging;
        setSearchDialog(null);
      });
    } else {
      restoreSearchFocus.current = false;
      setSearchDialog(null);
      void load({ kind: 'history', peerId, searchTarget, items: [], cursor: null, status: 'loading' });
    }
  }

  const searchHistory: NonNullable<FriendsHistoryAccess['search']> = async (...args) => {
    if (!search || pending.current || writeInFlight.current || searchInFlight.current || directoryReads.current) {
      return { status: 'busy' };
    }
    searchInFlight.current = true;
    setSearching(true);
    try {
      return await search(...args);
    } finally {
      searchInFlight.current = false;
      if (mounted.current) setSearching(false);
    }
  };

  function closeAlias() {
    restoreAliasFocus.current = true;
    setAliasEditor(null);
  }

  function closeIdentityReview() {
    restoreIdentityReviewFocus.current = true;
    setIdentityReview(undefined);
  }

  async function saveIdentityReview(fingerprint: string | null) {
    if (!setIdentityConfirmation || !identityReview || identityReview.status === 'saving' || view?.kind !== 'conversation' ||
        view.status !== 'ready' || identityReview.peerId !== view.peerId || pending.current || writeInFlight.current ||
        searchInFlight.current || document.hidden || !document.hasFocus()) return;
    const revision = request.current;
    const { peerId } = view;
    const isCurrent = () => revision === request.current && !document.hidden && document.hasFocus();
    setIdentityReview({ ...identityReview, status: 'saving' });
    try {
      const result = await setIdentityConfirmation(peerId, fingerprint);
      if (!isCurrent()) return;
      if (result.status === 'locked') { close(); return; }
      if (result.status === 'updated') {
        setView(current => current?.kind === 'conversation' && current.peerId === peerId
          ? { ...current, identityConfirmed: result.identityConfirmed ? true : undefined } : current);
        closeIdentityReview();
        return;
      }
      setIdentityReview({ ...identityReview, status: result.status === 'mismatch' ? 'mismatch' : 'error' });
    } catch {
      if (isCurrent()) setIdentityReview({ ...identityReview, status: 'error' });
    }
  }

  async function saveAlias(value: string | null) {
    if (!setAlias || !aliasEditor || view?.kind !== 'conversation' || view.status !== 'ready' ||
        pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
    pending.current = true;
    const current = ++request.current;
    setAliasEditor({ ...aliasEditor, status: 'saving' });
    try {
      const result = await setAlias(view.peerId, value);
      if (current !== request.current) return;
      if (document.hidden || !document.hasFocus()) {
        setAliasEditor(null);
        setView(null);
      } else if (result.status === 'updated') {
        setView({ ...view, alias: result.alias ?? undefined });
        closeAlias();
      } else if (result.status === 'none' || result.status === 'locked' || result.status === 'identity-required') {
        close();
      } else {
        setAliasEditor({ ...aliasEditor, status: 'error' });
      }
    } catch {
      if (current === request.current && !document.hidden && document.hasFocus()) {
        setAliasEditor({ ...aliasEditor, status: 'error' });
      }
    } finally {
      if (current === request.current) pending.current = false;
    }
  }

  async function togglePreference(preference: ConversationPreference) {
    const save = preference === 'favorite' ? setFavorite : setHidden;
    if (!save || editingAlias || view?.kind !== 'conversation' || view.status !== 'ready' ||
        pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
    pending.current = true;
    writeInFlight.current = true;
    const current = ++request.current;
    setWritingConversation(true);
    setPreferenceError(null);
    try {
      const result = await save(view.peerId, !view[preference]);
      if (current !== request.current) return;
      if (document.hidden || !document.hasFocus()) setView(null);
      else if (result.status === 'updated') {
        if ('favorite' in result) setView({ ...view, favorite: result.favorite });
        else {
          setHiddenOnly(false);
          close();
        }
      } else if (result.status === 'none' || result.status === 'locked' || result.status === 'identity-required') close();
      else setPreferenceError(preference);
    } catch {
      if (current === request.current && !document.hidden && document.hasFocus()) setPreferenceError(preference);
    } finally {
      writeInFlight.current = false;
      if (mounted.current) setWritingConversation(false);
      if (current === request.current) pending.current = false;
    }
  }

  function closeRemoval() {
    restoreRemovalFocus.current = true;
    setRemoval(null);
  }

  function requestRemoval(trigger: HTMLButtonElement, target: Removal['target'], skipConfirmation = false) {
    if (pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
    setImmediateRemovalError(false);
    const selection: Removal = { target, status: 'confirm' };
    if (target && skipConfirmation) {
      void removeFromHistory(selection, trigger);
      return;
    }
    removalTrigger.current = trigger;
    setRemoval(selection);
  }

  async function removeFromHistory(selection = removal, immediateTrigger?: HTMLButtonElement) {
    if (!selection || !view || view.kind === 'list' || view.status !== 'ready' ||
        pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
    const attempt = selection;
    const target = attempt.target;
    if (target ? !removeMessage : !clearHistory) return;
    pending.current = true;
    writeInFlight.current = true;
    const current = ++request.current;
    const mayDisplay = () => current === request.current && !document.hidden && document.hasFocus();
    let refreshed: HistoryView | undefined;
    setWritingConversation(true);
    if (!immediateTrigger) setRemoval({ ...attempt, status: 'removing' });
    function showRemovalError() {
      if (immediateTrigger) setImmediateRemovalError(true);
      else setRemoval({ ...attempt, status: 'error' });
    }
    function finishRemoval() {
      if (!immediateTrigger) closeRemoval();
      else if (document.activeElement === document.body || document.activeElement === immediateTrigger) {
        (archive.current?.querySelector<HTMLTextAreaElement>('.friends-draft-editor textarea') ?? heading.current)?.focus();
      }
    }
    try {
      await runConversationOperation(async () => {
        let result;
        if (target) result = target.direction === 'outgoing'
          ? await removeMessage?.(view.peerId, target.messageId, 'outgoing') : await removeMessage?.(view.peerId, target.messageId);
        else result = clearMixed ? await clearHistory?.(view.peerId, 'conversation') : await clearHistory?.(view.peerId);
        if (!mayDisplay()) return;
        if (result?.status === 'locked' || result?.status === 'identity-required') {
          close();
          return;
        }
        if (result?.status !== 'removed' && result?.status !== 'cleared' && result?.status !== 'none') {
          showRemovalError();
          return;
        }
        setReplyDraft(previous => previous && (!target || historyKey(previous.target) === historyKey(target)) ? null : previous);
        const removedKey = target ? historyKey(target) : null;
        const wasRemoved = (item: Parameters<typeof historyKey>[0]) => removedKey ? historyKey(item) === removedKey
          : clearMixed || item.direction !== 'outgoing';
        const items = view.items.filter(item => !wasRemoved(item)).map(item => {
          const reply = item.replyTo;
          if (!reply || reply.status !== 'available' || !wasRemoved(reply)) return item;
          const unavailable: FriendsReplyPreview = { messageId: reply.messageId, direction: reply.direction, status: 'unavailable' };
          return { ...item, replyTo: unavailable };
        });
        refreshed = { ...view, cursor: null, readToken: undefined, items };
        setView({ ...refreshed, status: 'loading' });
        if (!immediateTrigger) setRemoval({ target: target && { ...target, text: '' }, status: 'refreshing' });
        const confirmedPage = view.kind === 'conversation' ? await open?.(view.peerId, null) : undefined;
        const page = view.kind === 'conversation' ? confirmedPage : await read(view.peerId, null);
        if (!mayDisplay()) return;
        const confirmed = confirmedPage?.status === 'ready' ? confirmedPage : undefined;
        if (!page || page.status === 'none' || page.status === 'locked' || page.status === 'identity-required' ||
            (confirmed && confirmed.peerId !== view.peerId)) {
          close();
          return;
        }
        setView(page.status === 'ready' ? updatedHistory(refreshed, page, confirmed) : { ...refreshed, status: 'error' });
        finishRemoval();
      });
    } catch {
      if (mayDisplay()) {
        if (refreshed) {
          setView({ ...refreshed, status: 'error' });
          finishRemoval();
        } else showRemovalError();
      }
    } finally {
      writeInFlight.current = false;
      if (mounted.current) setWritingConversation(false);
      if (current === request.current) pending.current = false;
    }
  }

  async function runHistoryOperation<Result extends { status: string }>(
    operation: () => Promise<Result>,
    onResult?: (result: Result | { status: 'unavailable' }) => void,
  ): Promise<Result | { status: 'busy' | 'locked' | 'unavailable' }> {
    if (pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) {
      return { status: 'busy' };
    }
    pending.current = true;
    writeInFlight.current = true;
    const current = ++request.current;
    const mayDisplay = () => current === request.current && !document.hidden && document.hasFocus();
    setWritingConversation(true);
    try {
      const result = await runConversationOperation(operation);
      if (!mayDisplay()) return { status: 'locked' };
      if (result.status === 'locked' || result.status === 'identity-required') close();
      else onResult?.(result);
      return result;
    } catch {
      if (mayDisplay()) onResult?.({ status: 'unavailable' });
      return { status: 'unavailable' };
    } finally {
      writeInFlight.current = false;
      if (mounted.current) setWritingConversation(false);
      if (current === request.current) pending.current = false;
    }
  }

  function selectReply(target: FriendsReplyTarget) {
    if (!canReply || view?.kind !== 'conversation' || !view.draftToken || pending.current || writeInFlight.current ||
        searchInFlight.current || document.hidden || !document.hasFocus()) return;
    setReplyDraft({ peerId: view.peerId, draftToken: view.draftToken, target });
    archive.current?.querySelector<HTMLTextAreaElement>('.friends-draft-editor textarea')?.focus();
  }

  function openMessageMenu(item: HistoryItem, anchor: HTMLElement, x: number, y: number) {
    if (!view || view.kind === 'list' || view.status !== 'ready' || document.hidden || !document.hasFocus()) return false;
    if (!(copyText && item.text) && !canReply && !canRemoveMessage(view, item) &&
        !canMutateOwnText(view, item) && !(setSharedPin && sharedPins.states?.has(historyKey(item)))) return false;
    setMessageMenu({ key: historyKey(item), epoch: request.current, x, y, anchor });
    setCopyError(false);
    return true;
  }

  function canRemoveMessage(history: HistoryView, item: HistoryItem) {
    return Boolean(removeMessage && history.status === 'ready' &&
      (item.direction !== 'outgoing' || (history.kind === 'conversation' && history.outgoingHistory)));
  }

  function canMutateOwnText(history: HistoryView, item: HistoryItem) {
    return Boolean(mutateText && history.kind === 'conversation' && history.status === 'ready' && history.canMutateText &&
      item.direction === 'outgoing' && item.canMutateText && !item.attachment && !item.interactive);
  }

  async function copyMessageText(text: string, epoch: number) {
    if (!copyText || epoch !== request.current || document.hidden || !document.hasFocus()) return;
    try {
      await copyText(text);
    } catch {
      if (mounted.current && epoch === request.current && !document.hidden && document.hasFocus()) setCopyError(true);
    }
  }

  function openInteractiveEditor(kind: FriendsInteractiveCreation['kind']) {
    const selected = liveView.current;
    if (!canCreateInteractive || selected?.kind !== 'conversation' || !selected.deliveryToken || selected.status !== 'ready' ||
        writeInFlight.current || searchInFlight.current || pending.current || document.hidden || !document.hasFocus()) return;
    setInteractiveEditor({ token: selected.deliveryToken, kind });
  }

  async function commitInteractiveCreation(creation: FriendsInteractiveCreation, operationId: string) {
    const selected = liveView.current;
    const error = () => new Error(t('Не удалось добавить сообщение в очередь.'));
    if (!createInteractiveMessage || !editor || editor.kind !== creation.kind || selected?.kind !== 'conversation' ||
        selected.deliveryToken !== editor.token || selected.status !== 'ready' || !selected.canCreateInteractive ||
        interactivePending.current === editor.token || writeInFlight.current || searchInFlight.current || pending.current ||
        document.hidden || !document.hasFocus()) throw error();
    const { token } = editor;
    interactivePending.current = token;
    try {
      const result = await createInteractiveMessage({ peerId: selected.peerId, token, operationId, creation });
      const latest = liveView.current;
      if (result.status !== 'queued' || latest?.kind !== 'conversation' || latest.deliveryToken !== token ||
          document.hidden || !document.hasFocus()) throw error();
    } catch { throw error(); }
    finally { if (interactivePending.current === token) interactivePending.current = undefined; }
  }

  async function submitInteractiveAction(item: HistoryItem, action: FriendsInteractiveAction) {
    const selected = liveView.current;
    if (!actOnInteractiveMessage || selected?.kind !== 'conversation' || selected.status !== 'ready' || !selected.canInteract ||
        !selected.deliveryToken || interactivePending.current === selected.deliveryToken || !document.hasFocus() || document.hidden ||
        pending.current || writeInFlight.current || searchInFlight.current) return;
    const { deliveryToken: token, peerId } = selected;
    const key = historyKey(item);
    if (!selected.items.some(row => historyKey(row) === key && row.interactive)) return;
    interactivePending.current = token;
    setInteractiveFeedback({ token, key, status: 'pending' });
    let accepted = false;
    try {
      const result = await actOnInteractiveMessage({ peerId, token, messageId: item.messageId,
        direction: item.direction ?? 'incoming', action });
      accepted = result.status === 'queued';
    } catch { /* Keep the last confirmed projection when the action fails. */ }
    finally {
      if (interactivePending.current === token) interactivePending.current = undefined;
      const latest = liveView.current;
      if (mounted.current && latest?.kind === 'conversation' && latest.deliveryToken === token && document.hasFocus() && !document.hidden) {
        setInteractiveFeedback(accepted ? undefined : { token, key, status: 'failed' });
      }
    }
  }

  function saveCurrentAttachment(messageId: string) {
    const item = timelineItems?.get(historyKey({ messageId }));
    if (!saveAttachment || !view || view.kind === 'list' || view.status !== 'ready' ||
        !item?.attachment || item.attachmentDownload !== undefined || pending.current || writeInFlight.current ||
        searchInFlight.current || document.hidden || !document.hasFocus()) return;
    const { peerId } = view;
    setAttachmentFeedback({ peerId, messageId, status: 'saving' });
    void runHistoryOperation(() => saveAttachment({ peerId, messageId }), result => {
      setAttachmentFeedback(result.status === 'cancelled' ? null :
        { peerId, messageId, status: result.status === 'saved' ? 'saved' : 'failed' });
    });
  }

  function requestCurrentAttachmentDownload(messageId: string, trigger: HTMLButtonElement, recover: boolean) {
    const key = historyKey({ messageId });
    const item = timelineItems?.get(key);
    const selectedAt = Math.max(attachmentTime, Date.now());
    const availability = attachmentAvailability(item, selectedAt);
    if (!downloadAttachment || view?.kind !== 'conversation' || view.status !== 'ready' || !item?.attachment ||
        (recover ? availability !== 'expired' || item.attachmentRecoveryAvailable !== true || !view.deliveryToken : availability !== 'remote') ||
        pending.current || writeInFlight.current || searchInFlight.current ||
        document.hidden || !document.hasFocus()) return;
    const { peerId, deliveryToken } = view;
    setAttachmentFeedback({ peerId, messageId, deliveryToken, status: recover ? 'requesting-copy' : 'requesting' });
    void runHistoryOperation(() => downloadAttachment({ peerId, messageId, ...(recover && { recover: true }) }), result => {
      const latest = liveView.current;
      if (latest?.kind !== 'conversation' || latest.peerId !== peerId || latest.deliveryToken !== deliveryToken) return;
      let update: Pick<HistoryItem, 'attachmentDownload' | 'attachmentRequestExpiresAtMs'> | undefined;
      if (recover) {
        if (result.status === 'recovering' && Number.isSafeInteger(result.expiresAtMs) && result.expiresAtMs > selectedAt) {
          update = { attachmentDownload: 'recovering', attachmentRequestExpiresAtMs: result.expiresAtMs };
        }
      } else if (result.status === 'queued' || result.status === 'expired') {
        update = { attachmentDownload: result.status, attachmentRequestExpiresAtMs: undefined };
      }
      if (!update) {
        setAttachmentFeedback({ peerId, messageId, deliveryToken, status: recover ? 'request-copy-failed' : 'request-failed' });
        return;
      }
      setAttachmentFeedback(null);
      if (document.activeElement === trigger) trigger.closest('li')?.focus({ preventScroll: true });
      setView(current => current?.kind === 'conversation' && current.peerId === peerId && current.deliveryToken === deliveryToken ? {
        ...current,
        items: current.items.map(row => historyKey(row) === key && attachmentAvailability(row, selectedAt) === availability
          ? { ...row, ...update } : row),
      } : current);
    });
  }

  function toggleAttachmentPreview(target: FriendsReplyTarget) {
    if (!view || view.kind === 'list') return;
    if (attachmentPreview?.peerId === view.peerId && historyKey(attachmentPreview) === historyKey(target) &&
        attachmentPreview.status !== 'failed') {
      clearAttachmentPreview();
      return;
    }
    if (!previewAttachment || view.status !== 'ready' ||
        !canPreviewAttachment(timelineItems?.get(historyKey(target))) || pending.current ||
        writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
    const file = timelineItems?.get(historyKey(target))?.attachment;
    const gif = file && isFriendsGIFFile(file.kind, file.mediaType, file.name);
    const scope = { peerId: view.peerId, ...target };
    const address = { peerId: scope.peerId, messageId: scope.messageId,
      ...(scope.direction === 'outgoing' && { direction: 'outgoing' as const }) };
    clearAttachmentPreview();
    const epoch = previewEpoch.current;
    setAttachmentPreview({ ...scope, status: 'loading' });
    let bytes: (Uint8Array<ArrayBuffer> & { toBase64?(): string }) | undefined;
    void runHistoryOperation(async () => {
      const result = await previewAttachment(address);
      if (result.status === 'ready' && result.bytes instanceof ArrayBuffer) {
        bytes = new Uint8Array(result.bytes);
      }
      return result;
    }, result => {
      if (result.status !== 'ready') {
        if (previewEpoch.current === epoch) setAttachmentPreview({ ...scope, status: 'failed' });
        return;
      }
      try {
        if (previewEpoch.current !== epoch) return;
        if (gif && 'kind' in result && result.kind === 'gif' && result.mediaType === 'image/gif' && bytes?.byteLength &&
            bytes.byteLength === file.bytes && bytes.byteLength <= maxLocalFriendsGIFBytes) {
          const src = URL.createObjectURL(new Blob([bytes], { type: result.mediaType }));
          previewObjectURL.current = src;
          setAttachmentPreview({ ...scope, status: 'ready', src, epoch });
          return;
        }
        if (gif || !previewImageTypes.has(result.mediaType) || !bytes?.byteLength ||
            bytes.byteLength > previewImageLimit || typeof bytes.toBase64 !== 'function') {
          setAttachmentPreview({ ...scope, status: 'failed' });
          return;
        }
        const src = `data:${result.mediaType};base64,${bytes.toBase64()}`;
        setAttachmentPreview({ ...scope, status: 'ready', src, epoch });
      } catch {
        setAttachmentPreview({ ...scope, status: 'failed' });
      }
    }).finally(() => bytes?.fill(0));
  }

  async function queueCurrentAttachment({ peerId, token }: { peerId: string; token: string }): Promise<FriendsAttachmentQueueResult> {
    if (!queueAttachment || !open || view?.kind !== 'conversation' || view.status !== 'ready' ||
        view.peerId !== peerId || view.attachmentToken !== token) return { status: 'unavailable' };
    const result = await queueAttachmentAndRefresh(view, token, () => queueAttachment({ peerId, token }));
    return { status: result.status === 'busy' ? 'unavailable' : result.status };
  }

  const selectGallery: FriendsGalleryAccess['select'] = async input => {
    if (!gallery || !open || galleryPicker.current || !mounted.current || document.hidden || !document.hasFocus() ||
        view?.kind !== 'conversation' || view.status !== 'ready' || !view.canSendGallery ||
        view.peerId !== input.peerId || view.attachmentToken !== input.token) return { status: 'unavailable' };
    const picker: GalleryPicker = { peerId: input.peerId, token: input.token, request: request.current };
    galleryPicker.current = picker;
    try {
      const result = await gallery.select(input);
      if ((result.status === 'selected' || result.status === 'cancelled') && picker.cleared &&
          mounted.current && galleryPicker.current === picker && picker.request === request.current && !liveView.current) {
        await load({ kind: 'conversation', peerId: picker.peerId, items: [], cursor: null, status: 'loading' });
      }
      return result;
    } finally {
      if (galleryPicker.current === picker) galleryPicker.current = undefined;
    }
  };

  const pasteGallery: NonNullable<FriendsGalleryAccess['paste']> = async input => {
    const current = () => open && mounted.current && !document.hidden && document.hasFocus() &&
      liveView.current?.kind === 'conversation' && liveView.current.status === 'ready' && liveView.current.canSendGallery &&
      !liveView.current.temporaryTextOnly && liveView.current.peerId === input.peerId && liveView.current.attachmentToken === input.token;
    if (!gallery?.paste || galleryPicker.current || !current()) return { status: 'unavailable' };
    const result = await gallery.paste(input);
    return current() ? result : { status: 'locked' };
  };

  const queueVoice = window.desktop?.queueFriendsVoice;
  async function queueCurrentVoice(input: Parameters<NonNullable<typeof queueVoice>>[0]): Promise<FriendsAttachmentQueueResult> {
    if (!queueVoice || !open || view?.kind !== 'conversation' || view.status !== 'ready' ||
        view.peerId !== input.peerId || view.attachmentToken !== input.token) return { status: 'unavailable' };
    const result = await queueAttachmentAndRefresh(view, input.token, () => queueVoice(input));
    return { status: result.status === 'busy' ? 'unavailable' : result.status };
  }

  async function loadCurrentVoice(peerId: string, target: FriendsReplyTarget, mediaType: FriendsVoiceMediaType) {
    if (!previewAttachment || !view || view.kind === 'list' || view.status !== 'ready' || view.peerId !== peerId ||
        voiceAttachmentType(timelineItems?.get(historyKey(target))) !== mediaType) return { status: 'unavailable' as const };
    let raw: ArrayBuffer | undefined;
    const result = await runHistoryOperation(async () => {
      const response = await previewAttachment({ peerId, messageId: target.messageId,
        ...(target.direction === 'outgoing' && { direction: 'outgoing' as const }) });
      if (response.status === 'ready' && response.bytes instanceof ArrayBuffer) raw = response.bytes;
      return response;
    });
    if (result.status !== 'ready' && raw) new Uint8Array(raw).fill(0);
    return result;
  }

  function openGallery(item: HistoryItem, trigger: HTMLButtonElement) {
    if (!previewAttachment || !view || view.kind === 'list' || view.status !== 'ready' || activeVisual.current ||
        pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
    const groupKey = attachmentGroupKey(item);
    const grouped = groupKey ? attachmentGroups.get(groupKey) : undefined;
    const visibleItems = grouped ?? (item.attachmentGroup ? [item] : view.items);
    const items = visibleItems.flatMap((row): FriendsVisualSelection[] => {
      const kind = galleryMediaKind(row);
      if (!kind || !row.attachment) return [];
      return [{ peerId: view.peerId, viewKind: view.kind, deliveryToken: view.deliveryToken, kind,
        messageId: row.messageId, direction: row.direction ?? 'incoming', name: row.attachment.name,
        byteCount: row.attachment.bytes, mediaType: row.attachment.mediaType, trigger }];
    });
    const index = items.findIndex(row => historyKey(row) === historyKey(item));
    const selection = items[index];
    if (!selection || !matchesVisualSelection(liveView.current, selection)) return;
    clearAttachmentPreview();
    activeVisual.current = selection;
    setVisualGallery({ items, index });
  }

  function isCurrentVisual(selection: FriendsVisualSelection) {
    return activeVisual.current === selection && !document.hidden && document.hasFocus() &&
      matchesVisualSelection(liveView.current, selection);
  }

  function moveGallery(gallery: FriendsVisualGallery, index: number) {
    const current = gallery.items[gallery.index];
    const next = gallery.items[index];
    if (!next || !isCurrentVisual(current) || pending.current || writeInFlight.current || searchInFlight.current) return false;
    if (!matchesVisualSelection(liveView.current, next)) {
      closeGallery();
      return false;
    }
    retireGalleryMedia();
    activeVisual.current = next;
    setVisualGallery({ items: gallery.items, index });
    return true;
  }

  function closeGallery() {
    const selection = activeVisual.current;
    if (!selection) return;
    const restoreFocus = isCurrentVisual(selection);
    const epoch = liveEpoch.current;
    clearGallery();
    if (restoreFocus) window.setTimeout(() => {
      if (!activeVisual.current && epoch === liveEpoch.current && !document.hidden && document.hasFocus() &&
          selection.trigger.isConnected && matchesVisualSelection(liveView.current, selection)) {
        selection.trigger.focus({ preventScroll: true });
      }
    }, 0);
  }

  async function loadVisual(selection: FriendsVisualSelection) {
    const { peerId, messageId, direction, mediaType, byteCount, kind } = selection;
    const error = () => Error(t(kind === 'video' ? 'Не удалось воспроизвести видео.' : 'Не удалось загрузить изображение.'));
    if (!previewAttachment || !isCurrentVisual(selection)) throw error();
    let raw: ArrayBuffer | undefined;
    try {
      const result = await runHistoryOperation(async () => {
        if (!isCurrentVisual(selection)) return { status: 'unavailable' as const };
        const response = await previewAttachment({ peerId, messageId, ...(direction === 'outgoing' && { direction }) });
        if (response.status === 'ready' && response.bytes instanceof ArrayBuffer) raw = response.bytes;
        return response;
      });
      if (!isCurrentVisual(selection) || result.status !== 'ready' || !raw?.byteLength) throw error();
      const resultKind = 'kind' in result ? result.kind : undefined;
      if (kind === 'video' ? resultKind !== 'video' || result.mediaType !== mediaType || raw.byteLength !== byteCount ||
          raw.byteLength > previewVideoLimit : resultKind !== undefined || !previewImageTypes.has(result.mediaType) ||
          raw.byteLength > previewImageLimit) throw error();
      const url = URL.createObjectURL(new Blob([raw], { type: result.mediaType }));
      if (galleryUrl.current) URL.revokeObjectURL(galleryUrl.current);
      galleryUrl.current = url;
      return url;
    } finally {
      if (raw) new Uint8Array(raw).fill(0);
    }
  }

  async function saveVisual(selection: FriendsVisualSelection) {
    if (!saveAttachment || selection.direction !== 'incoming' || !isCurrentVisual(selection)) return false;
    const result = await runHistoryOperation(async () => isCurrentVisual(selection)
      ? saveAttachment({ peerId: selection.peerId, messageId: selection.messageId }) : { status: 'unavailable' as const });
    if (result.status === 'unavailable' || result.status === 'none') throw Error(t('Не удалось сохранить файл.'));
    return result.status === 'saved';
  }

  function queueAttachmentAndRefresh(selected: HistoryView, token: string, queue: () => Promise<FriendsAttachmentQueueResult>,
    onSettled?: (result: 'queued' | 'failed') => void) {
    const { peerId } = selected;
    const epoch = liveEpoch.current;
    return runHistoryOperation(async (): Promise<FriendsAttachmentQueueResult & { page?: FriendsOpenConversationPage }> => {
      const queued = await queue();
      if (queued.status !== 'queued' || !open || epoch !== liveEpoch.current || document.hidden || !document.hasFocus()) return queued;
      try {
        return { ...queued, page: await open(peerId, null) };
      } catch {
        return queued;
      }
    }, outcome => {
      if (outcome.status !== 'queued') {
        onSettled?.('failed');
        return;
      }
      const page = outcome.page;
      if (page && (page.status !== 'ready' || page.peerId !== peerId)) {
        close();
        return;
      }
      onSettled?.('queued');
      const draftToken = page?.draftToken;
      if (draftToken) {
        setReplyDraft(previous => previous?.peerId === peerId && previous.draftToken === selected.draftToken ?
          { ...previous, draftToken } : previous);
      }
      setView(previous => {
        if (previous?.kind !== 'conversation' || previous.peerId !== peerId || previous.attachmentToken !== token) return previous;
        if (!page) return { ...previous, attachmentToken: undefined };
        const refreshed = updatedHistory({ ...previous, cursor: null }, page, page);
        const boundary = page.items.at(-1);
        if (page.nextCursor === null || !boundary) return refreshed;
        const boundaryKey = historyKey(boundary);
        const overlap = previous.items.findIndex(item => historyKey(item) === boundaryKey);
        if (overlap < 0) return refreshed;
        const freshKeys = new Set(refreshed.items.map(historyKey));
        return { ...refreshed, items: [...refreshed.items, ...previous.items.slice(overlap + 1)
          .filter(item => !freshKeys.has(historyKey(item)))] };
      });
    });
  }

  function retryCurrentAttachment(messageId: string, rowId: string, trigger: HTMLButtonElement) {
    if (!retryAttachment || !open || view?.kind !== 'conversation' || view.status !== 'ready' ||
        !view.attachmentToken || pending.current || writeInFlight.current || searchInFlight.current ||
        document.hidden || !document.hasFocus()) return;
    const item = timelineItems?.get(historyKey({ messageId, direction: 'outgoing' }));
    if (item?.direction !== 'outgoing' || !item.attachment || item.deliveryStatus !== 'expired' || item.galleryDelivery) return;
    const { peerId, attachmentToken: token } = view;
    setAttachmentRetryFeedback(null);
    void queueAttachmentAndRefresh(view, token, () => retryAttachment({ peerId, messageId, token }), status => {
      if (status === 'queued' && document.activeElement === trigger) restoreRetryFocus.current = { peerId, rowId, trigger };
      setAttachmentRetryFeedback({ peerId, messageId, status });
    });
  }

  function requestTextMutation(messageId: string, action: 'edit' | 'delete', anchor: HTMLElement) {
    if (!mutateText || view?.kind !== 'conversation' || view.status !== 'ready' || !view.canMutateText || !view.deliveryToken ||
        pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
    const item = timelineItems?.get(historyKey({ messageId, direction: 'outgoing' }));
    if (item?.direction !== 'outgoing' || !item.canMutateText || item.attachment || item.interactive) return;
    textMutationAnchor.current = anchor;
    setTextMutation({ token: view.deliveryToken, messageId, text: item.text, action });
  }

  function closeTextMutation() {
    setTextMutation(undefined);
    const anchor = textMutationAnchor.current;
    textMutationAnchor.current = null;
    if (document.hasFocus()) (anchor?.isConnected ? anchor : heading.current)?.focus();
  }

  async function commitTextMutation() {
    if (!textMutation || !mutateText || view?.kind !== 'conversation' || view.deliveryToken !== textMutation.token ||
        pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
    const change = textMutation;
    const epoch = request.current;
    const input = { peerId: view.peerId, token: change.token, messageId: change.messageId };
    writeInFlight.current = true;
    setWritingConversation(true);
    const current = () => epoch === request.current && !document.hidden && document.hasFocus();
    try {
      const { status } = await mutateText(change.action === 'edit' ? { ...input, action: 'edit', text: change.text }
        : { ...input, action: 'delete' });
      if (!current()) return;
      if (status === 'locked') {
        setTextMutation(undefined);
        textMutationAnchor.current = null;
        return;
      }
      if (status !== 'queued') {
        setTextMutation(previous => previous === change ? { ...change, failed: true } : previous);
        return;
      }
      closeTextMutation();
    } catch {
      if (current()) setTextMutation(previous => previous === change ? { ...change, failed: true } : previous);
    } finally {
      if (epoch === request.current) {
        writeInFlight.current = false;
        setWritingConversation(false);
      }
    }
  }

  async function restoreCurrentTextDraft(messageId: string) {
    if (!restorePendingTextDraft || !open || view?.kind !== 'conversation' || view.status !== 'ready' ||
        !view.deliveryToken || !view.draftToken || pending.current || writeInFlight.current || searchInFlight.current ||
        document.hidden || !document.hasFocus()) return;
    const item = timelineItems?.get(historyKey({ messageId, direction: 'outgoing' }));
    if (item?.direction !== 'outgoing' || !canRestoreOutgoingTextDraft(item)) return;
    const { peerId, deliveryToken: token, draftToken } = view;
    const guard = draftRestoreGuard.current;
    if (guard?.token !== draftToken) return;
    const draftState = guard.state();
    if (draftState !== 'ready') {
      setDraftRestoreFailure({ token, messageId, draftExists: draftState === 'draft-exists' });
      return;
    }
    const epoch = request.current;
    const inScope = () => epoch === request.current && !document.hidden && document.hasFocus();
    const job = {};
    draftRestoreJob.current = job;
    draftRestorePending.current = true;
    writeInFlight.current = true;
    setWritingConversation(true);
    setDraftRestoreFailure(undefined);
    const reload = async () => {
      if (!inScope() || draftRestoreJob.current !== job) return;
      finishDraftRestore(job);
      await load({ kind: 'conversation', peerId, restoredDraftId: draftToken, items: [], cursor: null, status: 'loading' });
    };
    try {
      const result = await restorePendingTextDraft({ peerId, messageId, token, draftToken });
      if (!inScope() || result.status === 'locked') return;
      if (result.status === 'reload-required') {
        await reload();
        return;
      }
      if (result.status !== 'restored') {
        setDraftRestoreFailure({ token, messageId, draftExists: result.status === 'draft-exists' });
        return;
      }
      setView(previous => {
        if (previous?.kind !== 'conversation' || previous.peerId !== peerId || previous.deliveryToken !== token ||
            previous.draftToken !== draftToken) return previous;
        return { ...previous, draft: result.draft, draftToken: result.draftToken, sendToken: result.sendToken, restoredDraftId: messageId,
          items: previous.items.filter(row => row.direction !== 'outgoing' || row.messageId !== messageId) };
      });
    } catch {
      // A lost IPC response can follow a successful write. Read the protected draft instead of repeating the action.
      await reload();
    } finally {
      finishDraftRestore(job);
    }
  }

  async function retryCurrentText(messageId: string, rowId: string, trigger: HTMLButtonElement) {
    if (!retryText || !open || view?.kind !== 'conversation' || view.status !== 'ready' || !view.deliveryToken ||
        view.temporaryTextOnly || view.deliveryRouteMissing || view.retryRoutesReady !== true ||
        pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
    const item = timelineItems?.get(historyKey({ messageId, direction: 'outgoing' }));
    if (item?.direction !== 'outgoing' || item.attachment || item.deliveryStatus !== 'expired' || item.canRetryText !== true ||
        canRestoreOutgoingTextDraft(item)) return;
    const { peerId, deliveryToken: token } = view;
    const epoch = request.current;
    const inScope = () => epoch === request.current && !document.hidden && document.hasFocus();
    writeInFlight.current = true;
    setWritingConversation(true);
    setTextRetryFailure(undefined);
    try {
      const { status } = await retryText({ peerId, messageId, token });
      if (!inScope() || status === 'locked') return;
      if (status !== 'queued') {
        setTextRetryFailure({ token, messageId });
        return;
      }
      if (document.activeElement === trigger) restoreRetryFocus.current = { peerId, rowId, trigger };
      setView(previous => {
        if (previous?.kind !== 'conversation' || previous.peerId !== peerId || previous.deliveryToken !== token) return previous;
        const items = previous.items.map(row => row.direction === 'outgoing' && row.messageId === messageId && row.deliveryStatus === 'expired'
          ? { ...row, deliveryStatus: 'queued' as const, relayStorage: undefined, canRetryText: undefined, canRestoreDraft: undefined } : row);
        return { ...previous, items };
      });
    } catch {
      if (inScope()) setTextRetryFailure({ token, messageId });
    } finally {
      if (epoch === request.current) {
        writeInFlight.current = false;
        setWritingConversation(false);
      }
    }
  }

  function sendMessage(peerId: string, text: string, token: string, replyTo?: FriendsReplyTarget): Promise<FriendsConversationSendResult> {
    if (!send || (replyTo && (!replyScope || !replyItem || historyKey(replyScope.target) !== historyKey(replyTo)))) {
      return Promise.resolve({ status: 'unavailable' });
    }
    return submitConversationText(peerId, token,
      () => replyTo ? send(peerId, text, token, replyTo) : send(peerId, text, token), replyTo);
  }

  function sendAlternateMessage(peerId: string, text: string, token: string, choice: FriendsAddressedSendTarget) {
    const access = choice.kind === 'standby' ? standbySend : alternateSend;
    if (!access || replyScope || addressedTarget?.peerId !== peerId || addressedTarget.sendToken !== token ||
        !addressedTarget.targets.includes(choice)) return Promise.resolve({ status: 'unavailable' } as const);
    return submitConversationText(peerId, token, () => access.send(peerId, text, choice.token)).then(result => {
      if (choice.kind === 'standby' && result.status === 'unavailable') void refreshAddressedTarget.current?.();
      return result;
    });
  }

  function refreshAlternateAfterSavedDraft(peerId: string, token: string, choice: FriendsAddressedSendTarget) {
    const scope = readySendScope.current;
    if (scope?.peerId !== peerId || scope.token !== token || !mounted.current || document.hidden || !document.hasFocus()) return;
    setAddressedTarget(previous => previous && { ...previous, targets: previous.targets.filter(target => target !== choice) });
    void refreshAddressedTarget.current?.();
  }

  function submitConversationText(peerId: string, token: string, operation: () => Promise<FriendsConversationSendResult>,
    replyTo?: FriendsReplyTarget,
  ): Promise<FriendsConversationSendResult> {
    if (view?.kind !== 'conversation' || view.status !== 'ready' || view.peerId !== peerId || view.sendToken !== token) {
      return Promise.resolve({ status: 'unavailable' });
    }
    return runHistoryOperation(operation, result => {
      if (result.status !== 'queued' && result.status !== 'recovered' && result.status !== 'retry-ready') return;
      if (result.status === 'queued' && replyTo) setReplyDraft(previous => previous === replyScope ? null : previous);
      const item = result.status === 'retry-ready' ? undefined : result.item;
      setView(previous => {
        if (previous?.kind !== 'conversation' || previous.peerId !== peerId || previous.sendToken !== token) return previous;
        const key = item && historyKey(item);
        if (!item || !key || previous.items.some(existing => historyKey(existing) === key)) {
          return { ...previous, sendToken: result.sendToken };
        }
        return { ...previous, sendToken: result.sendToken, items: [item, ...previous.items],
          awaitingTimeline: previous.updateCursor ? [key, ...(previous.awaitingTimeline ?? [])] : undefined };
      });
    });
  }

  const isAlternatePickerCurrent = useCallback(() => {
    const latest = liveView.current;
    return !!alternatePicker && mounted.current && request.current === alternatePicker.epoch &&
      !document.hidden && document.hasFocus() && latest?.kind === 'conversation' && latest.status === 'ready' &&
      latest.peerId === alternatePicker.peerId && latest.sendToken === alternatePicker.sendToken;
  }, [alternatePicker]);

  function openAlternatePicker(mode: 'outgoing' | 'incoming', trigger: HTMLButtonElement) {
    if (!(mode === 'incoming' ? alternateInvitations : alternateDevices) ||
        view?.kind !== 'conversation' || view.status !== 'ready' || view.temporaryTextOnly || !view.sendToken ||
        pending.current || writeInFlight.current || searchInFlight.current ||
        document.hidden || !document.hasFocus()) return;
    setAlternatePicker({ mode, peerId: view.peerId, sendToken: view.sendToken, epoch: request.current, trigger });
  }

  const listAlternateInvitations = alternateInvitations?.list;
  const invitationPeer = view?.kind === 'conversation' && view.status === 'ready' && !view.temporaryTextOnly ? view.peerId : undefined;
  const invitationSendToken = invitationPeer && view?.kind === 'conversation' ? view.sendToken : undefined;
  useLayoutEffect(() => {
    const scope = invitationPeer && invitationSendToken ? { peerId: invitationPeer, token: invitationSendToken } : undefined;
    readySendScope.current = scope;
    setAlternateNotice(undefined);
    return () => { readySendScope.current = undefined; };
  }, [invitationPeer, invitationSendToken]);

  const listCurrentAlternateInvitations = useCallback((peerId: string, token: string): Promise<FriendsAlternateInvitationsResult> => {
    const scope = readySendScope.current;
    const epoch = liveEpoch.current;
    const current = () => mounted.current && liveEpoch.current === epoch && readySendScope.current === scope &&
      !document.hidden && document.hasFocus();
    if (!listAlternateInvitations || scope?.peerId !== peerId || scope.token !== token || !current()) {
      return Promise.resolve({ status: 'unavailable' });
    }
    const probe = alternateProbe.current;
    if (probe?.scope === scope && probe.epoch === epoch) return probe.task;
    const task = Promise.resolve().then(async (): Promise<FriendsAlternateInvitationsResult> => {
      if (!current()) return { status: 'unavailable' };
      const result = await listAlternateInvitations(peerId, token);
      if (!current()) return { status: 'unavailable' };
      setAlternateNotice(result.status === 'ready' ? { peerId, token, count: result.items.length } : undefined);
      return result;
    }).finally(() => {
      if (alternateProbe.current?.task === task) alternateProbe.current = undefined;
    });
    alternateProbe.current = { scope, epoch, task };
    return task;
  }, [listAlternateInvitations]);

  useEffect(() => {
    if (invitationPeer && invitationSendToken && listAlternateInvitations) {
      void listCurrentAlternateInvitations(invitationPeer, invitationSendToken).catch(() => {});
    }
  }, [invitationPeer, invitationSendToken, listAlternateInvitations, listCurrentAlternateInvitations]);

  const listAlternateSendTarget = alternateSend?.list;
  const listStandbySendTarget = standbySend?.list;
  useEffect(() => {
    const scope = readySendScope.current;
    const epoch = liveEpoch.current;
    if (!scope || (!listAlternateSendTarget && !listStandbySendTarget)) return;
    let active = true;
    let reading = false;
    let refreshAgain = false;
    let standbyRetryDelay = 1000;
    let standbyRetryTimer: number | undefined;
    const current = () => active && mounted.current && liveEpoch.current === epoch && readySendScope.current === scope &&
      !document.hidden && document.hasFocus();
    async function refresh() {
      if (!current() || !scope) return;
      if (reading) {
        refreshAgain = true;
        return;
      }
      reading = true;
      window.clearTimeout(standbyRetryTimer);
      let standbyUnavailable = false;
      try {
        const lookups = [ ['device', listAlternateSendTarget], ['standby', listStandbySendTarget] ] as const;
        const results = await Promise.allSettled(lookups.map(async ([kind, list]) => {
          const target = await list?.(scope.peerId, scope.token);
          return target?.status === 'ready' ? { ...target, kind } : undefined;
        }));
        if (!current()) return;
        const standby = results[1];
        standbyUnavailable = !!listStandbySendTarget && (standby.status !== 'fulfilled' || !standby.value);
        if (!standbyUnavailable) standbyRetryDelay = 1000;
        setAddressedTarget(previous => {
          const prior = previous?.peerId === scope.peerId && previous.sendToken === scope.token ? previous.targets : [];
          const targets = results.flatMap(result => {
            if (result.status !== 'fulfilled' || !result.value) return [];
            const target = result.value;
            return [prior.find(item => item.kind === target.kind && item.token === target.token && item.label === target.label) ?? target];
          });
          if (!targets.length) return undefined;
          if (previous && targets.length === prior.length && targets.every((target, index) => target === prior[index])) return previous;
          return { peerId: scope.peerId, sendToken: scope.token, targets };
        });
      } catch {
        if (current()) setAddressedTarget(undefined);
      } finally {
        reading = false;
        if (refreshAgain) {
          refreshAgain = false;
          void refresh();
        } else if (standbyUnavailable && current() && standbyRetryDelay <= 8000) {
          // A current signed standby proof can become available after the inbox starts.
          standbyRetryTimer = window.setTimeout(() => {
            standbyRetryDelay *= 2;
            void refresh();
          }, standbyRetryDelay);
        }
      }
    }
    refreshAddressedTarget.current = refresh;
    const unsubscribe = onActivity?.(() => void refresh());
    window.addEventListener('focus', refresh);
    void refresh();
    return () => {
      active = false;
      refreshAddressedTarget.current = undefined;
      unsubscribe?.();
      window.removeEventListener('focus', refresh);
      window.clearTimeout(standbyRetryTimer);
    };
  }, [invitationPeer, invitationSendToken, listAlternateSendTarget, listStandbySendTarget, onActivity]);
  const addressedChoices = addressedTarget?.peerId === invitationPeer &&
    addressedTarget?.sendToken === invitationSendToken ? addressedTarget?.targets : undefined;

  const invitationsCount = alternateNotice && alternateNotice.peerId === invitationPeer &&
    alternateNotice.token === invitationSendToken ? alternateNotice.count : 0;
  const alternateAccess = alternatePicker?.mode === 'incoming'
    ? alternateInvitations && { mode: 'incoming' as const, list: listCurrentAlternateInvitations, accept: alternateInvitations.accept }
    : alternateDevices && { mode: 'outgoing' as const, ...alternateDevices };
  const showAlternatePicker = alternateAccess && alternatePicker && view?.kind === 'conversation' &&
    view.status === 'ready' && !view.temporaryTextOnly &&
    view.peerId === alternatePicker.peerId && view.sendToken === alternatePicker.sendToken &&
    alternatePicker.epoch === request.current;

  useEffect(() => {
    if (alternatePicker && !showAlternatePicker) setAlternatePicker(undefined);
    if (!alternatePicker) {
      restoreAlternateFocus.current?.focus();
      restoreAlternateFocus.current = null;
    }
  }, [alternatePicker, showAlternatePicker]);

  function diagnosticsCurrent(scope: RelayDiagnosticsScope, current: View | null) {
    return relayDiagnosticsScope.current === scope && scope.epoch === request.current &&
      current?.kind === 'conversation' && current.status === 'ready' && current.peerId === scope.peerId &&
      current.draftToken === scope.draftToken;
  }

  async function refreshRelayDiagnostics(scope: RelayDiagnosticsScope) {
    const mayRead = () => mounted.current && diagnosticsCurrent(scope, liveView.current) &&
      !document.hidden && document.hasFocus();
    if (!readRelayDiagnostics || !mayRead() || scope.reading) return;
    scope.reading = true;
    setRelayDiagnostics({ scope });
    try {
      const result = await readRelayDiagnostics(scope.peerId, scope.draftToken);
      if (!mayRead()) return;
      if (result.status === 'locked') close();
      else setRelayDiagnostics({ scope, result });
    } catch {
      if (mayRead()) setRelayDiagnostics({ scope, result: { status: 'unavailable' } });
    } finally {
      scope.reading = false;
    }
  }

  const openMissingRelaySelection = openRelayNodes && view?.kind === 'conversation' && view.status === 'ready' &&
    view.deliveryRouteMissing === true ? () => {
    if (pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
    if (liveView.current?.kind !== 'conversation' || liveView.current.peerId !== view.peerId ||
        liveView.current.status !== 'ready' || !liveView.current.deliveryRouteMissing) return;
    setDeliveryId(null);
    openRelayNodes();
  } : undefined;

  function openRelayDiagnostics(trigger: HTMLButtonElement) {
    if (!readRelayDiagnostics || relayDiagnosticsScope.current ||
        view?.kind !== 'conversation' || view.status !== 'ready' || !view.draftToken ||
        pending.current || writeInFlight.current || searchInFlight.current ||
        document.hidden || !document.hasFocus()) return;
    const scope: RelayDiagnosticsScope = { peerId: view.peerId, draftToken: view.draftToken,
      epoch: request.current, trigger, reading: false };
    relayDiagnosticsScope.current = scope;
    void refreshRelayDiagnostics(scope);
  }

  function dismissRelayDiagnostics(scope: RelayDiagnosticsScope) {
    if (!diagnosticsCurrent(scope, liveView.current)) return;
    if (!document.hidden && document.hasFocus()) restoreDiagnosticsFocus.current = scope.trigger;
    relayDiagnosticsScope.current = undefined;
    setRelayDiagnostics(undefined);
  }

  const showRelayDiagnostics = !!(readRelayDiagnostics && relayDiagnostics && diagnosticsCurrent(relayDiagnostics.scope, view));
  useLayoutEffect(() => {
    if (relayDiagnostics && !showRelayDiagnostics) {
      relayDiagnosticsScope.current = undefined;
      setRelayDiagnostics(undefined);
    }
    if (!relayDiagnostics && restoreDiagnosticsFocus.current) {
      restoreDiagnosticsFocus.current.focus();
      restoreDiagnosticsFocus.current = null;
    }
  }, [relayDiagnostics, showRelayDiagnostics]);

  const peerProfileCurrent = useCallback((scope: PeerProfileScope, current: View | null) => {
    return peerProfileScope.current === scope && scope.epoch === request.current &&
      current?.kind === 'conversation' && current.status === 'ready' && current.peerId === scope.peerId &&
      current.profileExchange === true;
  }, []);

  const isPeerProfileCurrent = useCallback(() => !!(peerProfileDialog && mounted.current &&
    peerProfileCurrent(peerProfileDialog, liveView.current) && !document.hidden && document.hasFocus()),
  [peerProfileDialog, peerProfileCurrent]);

  function openPeerProfile(trigger: HTMLButtonElement) {
    if (!peerProfile || peerProfileScope.current || view?.kind !== 'conversation' ||
        view.status !== 'ready' || view.profileExchange !== true ||
        pending.current || writeInFlight.current || searchInFlight.current ||
        document.hidden || !document.hasFocus()) return;
    const scope = { peerId: view.peerId, epoch: request.current, trigger };
    peerProfileScope.current = scope;
    setPeerProfileDialog(scope);
  }

  function dismissPeerProfile(scope: PeerProfileScope) {
    if (!peerProfileCurrent(scope, liveView.current)) return;
    if (!document.hidden && document.hasFocus()) restorePeerProfileFocus.current = scope.trigger;
    peerProfileScope.current = undefined;
    setPeerProfileDialog(undefined);
  }

  const showPeerProfile = !!(peerProfile && peerProfileDialog && peerProfileCurrent(peerProfileDialog, view));
  useEffect(() => {
    if (peerProfileDialog && !showPeerProfile) {
      peerProfileScope.current = undefined;
      setPeerProfileDialog(undefined);
    }
    if (!peerProfileDialog && restorePeerProfileFocus.current) {
      restorePeerProfileFocus.current.focus();
      restorePeerProfileFocus.current = null;
    }
  }, [peerProfileDialog, showPeerProfile]);

  function openRelationship(action: RelationshipAction, trigger: HTMLButtonElement) {
    if (pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
    relationshipTrigger.current = trigger;
    setRelationshipAction(action);
  }

  function openBookmarks(trigger: HTMLButtonElement) {
    if (pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
    bookmarksTrigger.current = trigger;
    setBookmarksOpen(true);
  }

  function closeBookmarks() {
    restoreBookmarksFocus.current = true;
    setBookmarksOpen(false);
  }

  function readCurrentBookmarks(cursor: string | null): Promise<FriendsHistoryPage> {
    if (!listBookmarks || !view || view.kind === 'list') return Promise.resolve({ status: 'unavailable' });
    return runHistoryOperation(() => listBookmarks(view.peerId, cursor));
  }

  function openBookmarkedMessage(target: FriendsReplyTarget) {
    if (!bookmarksOpen) return;
    openHistoryMessage(target, paging => {
      restoreBookmarksFocus.current = paging;
      setBookmarksOpen(false);
    });
  }

  async function readHistoryJump(selected: HistoryView, target: FriendsReplyTarget, current: () => boolean) {
    const targetKey = historyKey(target);
    const pages: HistoryJumpPage[] = [];
    if (selected.items.some(item => historyKey(item) === targetKey)) return { status: 'ready' as const, pages };
    const seen = new Set<string>();
    let cursor = selected.cursor;
    while (cursor !== null && pages.length < historyJumpPageLimit && !seen.has(cursor)) {
      if (!current()) return { status: 'locked' as const };
      seen.add(cursor);
      const livePage = selected.kind === 'conversation' ? await open?.(selected.peerId, cursor) : undefined;
      const reply = selected.kind === 'conversation' ? livePage : await read(selected.peerId, cursor);
      if (reply?.status === 'locked' || reply?.status === 'identity-required' || reply?.status === 'none') return reply;
      if (reply?.status !== 'ready' || (livePage?.status === 'ready' && livePage.peerId !== selected.peerId) ||
          (reply.nextCursor !== null && seen.has(reply.nextCursor))) break;
      pages.push({ page: reply, ...(livePage?.status === 'ready' && { confirmed: livePage }) });
      if (reply.items.some(item => historyKey(item) === targetKey)) break;
      cursor = reply.nextCursor;
    }
    return { status: 'ready' as const, pages };
  }

  function openHistoryMessage(target: FriendsReplyTarget, onJump?: (paging: boolean) => void) {
    if (!view || view.kind === 'list' || view.status !== 'ready' ||
        pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
    const selected = view;
    const targetKey = historyKey(target);
    const epoch = liveEpoch.current;
    const paging = selected.cursor !== null && !selected.items.some(item => historyKey(item) === targetKey);
    onJump?.(paging);

    function reveal(pages: HistoryJumpPage[]) {
      setView(previous => {
        if (previous?.kind !== selected.kind || previous.peerId !== selected.peerId ||
            previous.status !== 'ready' || previous.cursor !== selected.cursor) return previous;
        return appendHistoryJump({ ...previous, searchTarget: target }, pages);
      });
    }

    if (!paging) {
      reveal([]);
      return;
    }

    void runHistoryOperation(() => readHistoryJump(selected, target,
      () => epoch === liveEpoch.current && !document.hidden && document.hasFocus()), result => {
      if (result.status === 'none') close();
      else reveal(result.status === 'ready' ? result.pages : []);
    });
  }

  function changeBookmark(target: FriendsReplyTarget, bookmarked: boolean, inDialog = false) {
    if (!setBookmark || !view || view.kind === 'list') return Promise.resolve({ status: 'unavailable' as const });
    if (!inDialog) setBookmarkError(false);
    return runHistoryOperation(() => target.direction === 'outgoing'
      ? setBookmark(view.peerId, target.messageId, bookmarked, 'outgoing')
      : setBookmark(view.peerId, target.messageId, bookmarked), result => {
      if (result.status === 'updated' || result.status === 'none') {
        const marker = result.status === 'updated' && result.bookmarked ? true : undefined;
        setView(previous => previous && previous.kind !== 'list' && previous.peerId === view.peerId ?
          { ...previous, items: previous.items.map(item => historyKey(item) === historyKey(target) ? { ...item, bookmarked: marker } : item) } : previous);
      } else if (!inDialog) setBookmarkError(true);
    });
  }

  function changeSharedPin(item: HistoryItem, pinned: boolean) {
    if (!setSharedPin || !pinScope?.canSharePins || !pinScope.deliveryToken || !sharedPins.states?.has(historyKey(item))) return;
    const { peerId, deliveryToken: token } = pinScope;
    setPinError(undefined);
    void runHistoryOperation(() => setSharedPin({ peerId, token, messageId: item.messageId, direction: item.direction ?? 'incoming', pinned }), result => {
      if (result.status === 'queued' || result.status === 'unchanged') sharedPins.refresh();
      else if (result.status !== 'locked') setPinError(token);
    });
  }

  if (checkingResume) return <p role="status">{t('Загружаем историю…')}</p>;

  const aliasDraft = aliasEditor?.draft ?? '';
  const rawAliasTooLong = aliasDraft.length > 512;
  const aliasValue = rawAliasTooLong ? '' : aliasDraft.normalize('NFC').trim();
  const invalidAliasChars = !rawAliasTooLong && /[\p{Cc}\p{Cs}\p{Bidi_Control}\u2028\u2029]/u.test(aliasDraft);
  const aliasTooLong = rawAliasTooLong || [...aliasValue].length > 64;
  const savingAlias = aliasEditor?.status === 'saving';
  const menuItem = messageMenu && messageMenu.epoch === request.current && view &&
    view.kind !== 'list' && view.status === 'ready' ? view.items.find(item => historyKey(item) === messageMenu.key) : undefined;
  const messageActions: MenuItem[] = [];
  if (messageMenu && menuItem && view && view.kind !== 'list') {
    const busy = writingConversation || searching;
    const target: FriendsReplyTarget = { messageId: menuItem.messageId, direction: menuItem.direction ?? 'incoming' };
    function afterMenuClose(action: () => void) {
      // The shared menu restores the row focus before reply or confirmation moves focus elsewhere.
      flushSync(() => setMessageMenu(null));
      if (messageMenu?.epoch === request.current) action();
    }
    if (canReply) messageActions.push({ icon: 'reply', label: t('Ответить'), disabled: busy,
      action: () => afterMenuClose(() => selectReply(target)) });
    if (copyText && menuItem.text) messageActions.push({ icon: 'copy', label: t('Скопировать текст'),
      action: () => void copyMessageText(menuItem.text, messageMenu.epoch) });
    if (canMutateOwnText(view, menuItem)) {
      messageActions.push({ icon: 'edit', label: t('Редактировать сообщение'), disabled: busy,
        action: () => afterMenuClose(() => requestTextMutation(menuItem.messageId, 'edit', messageMenu.anchor)) });
      messageActions.push({ icon: 'trash', label: t('Удалить у всех'), disabled: busy, danger: true,
        action: () => afterMenuClose(() => requestTextMutation(menuItem.messageId, 'delete', messageMenu.anchor)) });
    }
    const pinned = sharedPins.states?.get(historyKey(menuItem));
    if (setSharedPin && pinScope?.canSharePins && pinned !== undefined) messageActions.push({ icon: pinned ? 'pin-off' : 'pin',
      label: t(pinned ? 'Открепить для обоих' : 'Закрепить для обоих'), disabled: busy,
      action: () => afterMenuClose(() => changeSharedPin(menuItem, !pinned)) });
    if (canRemoveMessage(view, menuItem)) {
      const { text, messageId, direction } = menuItem;
      const remove = (skipConfirmation: boolean) => afterMenuClose(() => {
        const trigger = messageMenu.anchor.querySelector<HTMLButtonElement>('.friends-message-remove');
        if (trigger) requestRemoval(trigger, { text, messageId, direction }, skipConfirmation);
      });
      messageActions.push({ icon: 'trash', label: t('Удалить сообщение'), danger: true, disabled: busy,
        separatorBefore: messageActions.length > 0, action: () => remove(false), shiftAction: () => remove(true) });
    }
  }

  const directoryContent = contacts && <>
    {setHidden && <Button type="button" className="friends-hidden-toggle" aria-pressed={hiddenOnly}
      aria-disabled={writingConversation || searching || readingContacts || undefined}
      onClick={() => {
        if (!writeInFlight.current && !searchInFlight.current && !directoryReads.current) setHiddenOnly(value => !value);
      }}>{t('Скрытые диалоги')}</Button>}
    {(writingConversation || searching && !searchOpen) && <p role="status">{t('Загружаем список…')}</p>}
    <FriendsDirectory kind="friends" key={hiddenOnly ? 'hidden' : 'visible'} list={readContacts}
      onClear={contacts.onClear} onChanged={contacts.onChanged} hiddenOnly={hiddenOnly}
      refreshPaused={searchOpen || searching || writingConversation}
      unreadOnly={markRead ? unreadOnly : undefined} onUnreadOnlyChange={markRead ? setUnreadOnly : undefined}
      selectedPeerId={view?.kind === 'conversation' ? view.peerId : undefined}
      onOpen={open && (peerId => void load({ kind: 'conversation', peerId, items: [], cursor: null, status: 'loading' }))}/>
  </>;

  return <>
    {search && railSearchHost && <FriendsRailSearchButton host={railSearchHost}
      busy={checkingResume || writingConversation || searching || readingContacts || view?.status === 'loading'}
      onOpen={button => openSearch(button, null)}/>}
    {railDirectoryHost === undefined ? !view && !writingConversation && (!searching || searchOpen) && directoryContent :
      railDirectoryHost && directoryContent &&
      createPortal(<section className="friends-rail-dialogs" aria-label={t('Личные диалоги')}>
        <h2>{t('Личные диалоги')}</h2>{directoryContent}
      </section>, railDirectoryHost)}
    <div className="friends-conversations" ref={archive}>
      {!view && railDirectoryHost && contacts && <p>{t('Выберите диалог в боковой панели.')}</p>}
      {screen !== 'conversation' && <Button type="button" aria-expanded={view !== null} aria-controls={view ? id : undefined}
        aria-disabled={writingConversation || searching || undefined}
        onClick={() => {
          if (view) close();
          else showList();
        }}>{t('Личные диалоги')}</Button>}
      {(!view || view.kind === 'list') && search && <Button type="button" className="friends-global-search"
        aria-haspopup="dialog" aria-disabled={writingConversation || searching || readingContacts || view?.status === 'loading' || undefined}
        onClick={event => openSearch(event.currentTarget, null)}>{t('Поиск по истории')}</Button>}
      {view && <section id={id} aria-labelledby={id + '-title'}>
        <h3 id={id + '-title'} ref={heading} tabIndex={-1}
          className={view.kind === 'conversation' ? 'friends-conversation-heading' : undefined}
          aria-describedby={view.kind === 'conversation' ? id + '-peer-id' : undefined}>
          {view.kind === 'conversation' ? <>
            <Avatar name={view.alias || shortFriendsId(view.peerId)}/>
            <bdi dir={view.alias ? 'auto' : 'ltr'} title={view.alias ? undefined : view.peerId}
              className="friends-conversation-alias">{view.alias || shortFriendsId(view.peerId)}</bdi>
          </> : t(view.kind === 'list' ? (view.outgoingHistory ? 'Диалоги с сохранёнными сообщениями' : 'Диалоги с входящими сообщениями')
            : view.outgoingHistory ? 'История сообщений' : 'Входящие сообщения')}
        </h3>
        {view.kind === 'conversation' && view.acceptanceQueued &&
          <p role="status">{t('Ответ на запрос добавлен в очередь.')}</p>}
        <div className="friends-conversations-actions">
          {view.kind === 'history' && <Button type="button" aria-disabled={view.status === 'loading' || undefined}
            onClick={showList}>{t('Назад к диалогам')}</Button>}
          <Button type="button" onClick={close}>{t(view.kind === 'conversation' && contacts ? 'Друзья' : 'Закрыть')}</Button>
          {view.kind === 'conversation' && view.status === 'ready' && view.profileExchange === true && peerProfile &&
            <Button type="button" className="friends-peer-profile-open" aria-haspopup="dialog"
              aria-disabled={writingConversation || searching || undefined}
              onClick={event => openPeerProfile(event.currentTarget)}>{t('Профиль друга')}</Button>}
          {view.kind === 'conversation' && view.status === 'ready' && setIdentityConfirmation &&
            <Button type="button" aria-haspopup="dialog"
              aria-disabled={writingConversation || searching || undefined} onClick={event => {
                if (!pending.current && !writeInFlight.current && !searchInFlight.current && !document.hidden && document.hasFocus()) {
                  identityReviewTrigger.current = event.currentTarget;
                  setIdentityReview({ peerId: view.peerId, fingerprint: '', status: 'editing' });
                }
              }}>{t(view.identityConfirmed ? 'Отпечаток сверен' : 'Сверить отпечаток')}</Button>}
          {view.kind !== 'list' && view.status === 'ready' && search &&
            <Button type="button" aria-haspopup="dialog" aria-disabled={writingConversation || searching || undefined}
              onClick={event => openSearch(event.currentTarget, view.peerId)}>{t('Поиск в диалоге')}</Button>}
          {view.kind !== 'list' && view.status === 'ready' && listBookmarks &&
            <Button type="button" className="friends-bookmarks-open" aria-haspopup="dialog"
              aria-disabled={writingConversation || searching || undefined}
              onClick={event => openBookmarks(event.currentTarget)}>{t('Закладки сообщений')}</Button>}
          {listSharedPins && pinScope?.deliveryToken &&
            <Button type="button" aria-haspopup="dialog" aria-disabled={writingConversation || searching || undefined}
              onClick={event => {
                if (!pinScope.deliveryToken || pending.current || writeInFlight.current || searchInFlight.current ||
                    document.hidden || !document.hasFocus()) return;
                setPinList({ peerId: pinScope.peerId, token: pinScope.deliveryToken, trigger: event.currentTarget });
              }}>{t('Закреплённые сообщения')}</Button>}
          {view.kind === 'conversation' && view.status === 'ready' && !view.temporaryTextOnly && view.draftToken && readRelayDiagnostics &&
            !(view.deliveryRouteMissing === true && saveDraft) &&
            <Button type="button" className="friends-relay-diagnostics-open" aria-haspopup="dialog"
              aria-disabled={writingConversation || searching || undefined}
              onClick={event => openRelayDiagnostics(event.currentTarget)}>{t('Диагностика доставки')}</Button>}
          {view.kind === 'conversation' && view.status === 'ready' && !view.temporaryTextOnly && view.sendToken && alternateDevices &&
            <Button type="button" aria-haspopup="dialog" aria-disabled={writingConversation || searching || undefined}
              onClick={event => openAlternatePicker('outgoing', event.currentTarget)}>{t('Другое устройство')}</Button>}
          {view.kind === 'conversation' && view.status === 'ready' && !view.temporaryTextOnly && view.sendToken && alternateInvitations &&
            <Button type="button" className="friends-alternate-invitations" aria-haspopup="dialog"
              aria-disabled={writingConversation || searching || undefined} onClick={event => openAlternatePicker('incoming', event.currentTarget)}>
              {t('Запросы на подключение')}{invitationsCount > 0 ? ' (' + invitationsCount + ')' : ''}
            </Button>}
          {view.kind === 'conversation' && view.status === 'ready' && notifications &&
            <Button type="button" className="friends-peer-notifications" aria-haspopup="dialog"
              aria-disabled={writingConversation || searching || undefined} onClick={event => {
                if (pending.current || writeInFlight.current || searchInFlight.current || document.hidden || !document.hasFocus()) return;
                notificationsTrigger.current = event.currentTarget;
                setNotificationsOpen(true);
              }}>{t('Уведомления диалога')}</Button>}
          {view.kind !== 'list' && view.status === 'ready' && clearHistory &&
            (view.items.some(item => clearMixed || item.direction !== 'outgoing') || view.cursor !== null) &&
            <Button type="button" className="friends-history-clear" aria-haspopup="dialog"
              aria-disabled={writingConversation || searching || undefined}
              onClick={event => requestRemoval(event.currentTarget, null)}>{t(clearHistoryLabel)}</Button>}
          {view.kind === 'conversation' && view.status === 'ready' && setFavorite &&
            <Button type="button" aria-disabled={writingConversation || searching || undefined} onClick={() => void togglePreference('favorite')}>
              {t(view.favorite ? 'Убрать из избранного' : 'Добавить в избранное')}
            </Button>}
          {view.kind === 'conversation' && view.status === 'ready' && setHidden &&
            <Button type="button" aria-disabled={writingConversation || searching || undefined} onClick={() => void togglePreference('hidden')}>
              {t(view.hidden ? 'Вернуть в список друзей' : 'Скрыть диалог')}
            </Button>}
          {view.kind === 'conversation' && view.status === 'ready' && setAlias &&
            <Button type="button" aria-disabled={writingConversation || searching || undefined} onClick={event => {
              if (pending.current || writingConversation || writeInFlight.current || searchInFlight.current) return;
              aliasTrigger.current = event.currentTarget;
              setAliasEditor({ draft: view.alias ?? '', status: 'editing' });
            }}>{t('Изменить псевдоним')}</Button>}
          {view.kind === 'conversation' && view.status === 'ready' && relationship && <>
            <Button type="button" aria-haspopup="dialog" aria-disabled={writingConversation || searching || undefined}
              onClick={event => openRelationship('remove', event.currentTarget)}>{t('Удалить из друзей')}</Button>
            <Button type="button" aria-haspopup="dialog" aria-disabled={writingConversation || searching || undefined}
              onClick={event => openRelationship('block', event.currentTarget)}>{t('Заблокировать контакт')}</Button>
          </>}
        </div>
        {view.kind === 'conversation' && preferenceError &&
          <p className="text-error" role="alert">{t(preferenceError === 'favorite'
            ? 'Не удалось изменить избранное. Попробуйте ещё раз.'
            : 'Не удалось изменить видимость диалога. Попробуйте ещё раз.')}</p>}
        {view.kind !== 'list' && bookmarkError &&
          <p className="text-error" role="alert">{t('Не удалось изменить закладку в защищённом хранилище.')}</p>}
        {view.kind !== 'list' && immediateRemovalError &&
          <p className="text-error" role="alert">{t('Не удалось удалить сообщение. Попробуйте ещё раз.')}</p>}
        {view.kind !== 'list' && copyError &&
          <p className="text-error" role="alert">{t('Не удалось скопировать текст.')}</p>}
        {view.kind === 'list' && view.peers.length > 0 && <ul className="friends-conversations-peers">
          {view.peers.map(peerId => <li key={peerId}>
            <Button type="button" aria-disabled={view.status === 'loading' || undefined} onClick={() => void load({
              kind: 'history', peerId, items: [], cursor: null, status: 'loading',
            })} title={peerId} aria-label={peerId}>{shortFriendsId(peerId)}</Button>
          </li>)}
        </ul>}
        {view.kind !== 'list' && <>
          <p id={id + '-peer-id'} className="friends-conversations-peer" dir="ltr">{view.peerId}</p>
          {thumbnailPeerId && previewAttachment && thumbnailRows.length > 0 &&
            <Button type="button" aria-pressed={showThumbnails} onClick={() => {
              if (showThumbnails) clearThumbnails();
              showSessionThumbnails = !showThumbnails;
              setShowThumbnails(showSessionThumbnails);
            }}>{t('Миниатюры фото и видео')}</Button>}
          {view.status === 'ready' && resultKey && !timelineItems?.has(resultKey) && <p role="status">{t(view.cursor
            ? 'Чтобы найти выбранное сообщение, загрузите более раннюю историю.'
            : 'Выбранное сообщение больше недоступно в истории.')}</p>}
          {pinError && pinError === pinScope?.deliveryToken && <p className="text-error" role="alert">{t('Не удалось изменить общее закрепление.')}</p>}
          {view.items.length > 0 && <ol className="friends-conversations-messages">{(() => {
            const renderHistoryItem = (item: HistoryItem) => {
              const key = historyKey(item);
              const rowId = `${id}-${key}`;
              const downloadStatus = attachmentAvailability(item, attachmentTime);
              const canSaveAttachment = !!(item.direction !== 'outgoing' && item.attachment && !item.attachmentPreviewOnly && item.attachmentDownload === undefined &&
                saveAttachment && view.status === 'ready');
              const canPreview = previewAttachment && view.status === 'ready' && canPreviewAttachment(item);
              const canViewVideo = previewAttachment && view.status === 'ready' && videoAttachmentType(item);
              const canDownload = item.direction !== 'outgoing' && item.attachment && downloadStatus === 'remote' &&
                view.kind === 'conversation' && view.status === 'ready' && !view.temporaryTextOnly && downloadAttachment;
              const canRecoverAttachment = item.direction !== 'outgoing' && item.attachment && downloadStatus === 'expired' &&
                item.attachmentRecoveryAvailable === true && view.kind === 'conversation' && view.status === 'ready' &&
                !view.temporaryTextOnly && view.deliveryToken && downloadAttachment;
              const rowHasActions = item.direction === 'outgoing' ?
                canPreview || canViewVideo || (view.kind === 'conversation' && (canReply || item.deliveryStatus || canRemoveMessage(view, item))) :
                canDownload || canRecoverAttachment || canSaveAttachment || canPreview || canViewVideo || canReply ||
                  (setBookmark && view.status === 'ready') || canRemoveMessage(view, item);
              const contextHandlers = {
                tabIndex: ((copyText && item.text) || canMutateOwnText(view, item) ||
                  (setSharedPin && pinScope?.canSharePins && sharedPins.states?.has(key))) &&
                  view.status === 'ready' && !rowHasActions ? 0 : -1,
                onContextMenu(event: MouseEvent<HTMLLIElement>) {
                  if (!event.defaultPrevented && openMessageMenu(item, event.currentTarget, event.clientX, event.clientY)) {
                    event.preventDefault();
                  }
                },
                onKeyDown(event: KeyboardEvent<HTMLLIElement>) {
                  if (event.defaultPrevented || (event.key !== 'ContextMenu' && !(event.shiftKey && event.key === 'F10'))) return;
                  const { left, bottom } = (event.target as HTMLElement).getBoundingClientRect();
                  if (openMessageMenu(item, event.currentTarget, left, bottom)) event.preventDefault();
                },
              };
              const reference = item.replyTo;
              const referenceKey = reference && historyKey(reference);
              const referencedItem = referenceKey ? timelineItems?.get(referenceKey) : undefined;
              const openQuote = reference?.status === 'available' && referenceKey !== key
                ? referencedItem ? () => focusHistoryRow(document.getElementById(`${id}-${referenceKey}`))
                  : view.status === 'ready' && view.cursor !== null ? () => openHistoryMessage(reference) : undefined
                : undefined;
              const quote = reference && <FriendsReplyQuote reply={reference} onOpen={openQuote}
                attachmentName={referencedItem?.attachment?.name}/>;
              const sharedPin = sharedPins.states?.get(key) === true && <span className="chat-message-pinned" role="img"
                aria-label={t('Закреплённое сообщение')} title={t('Закреплённое сообщение')}>
                <Icon name="pin" size={14}/>
              </span>;
              const replyAction = canReply && <button type="button" className="icon-button" aria-label={t('Ответить')}
                title={t('Ответить')} aria-disabled={writingConversation || searching || undefined}
                onClick={() => selectReply({ messageId: item.messageId, direction: item.direction ?? 'incoming' })}>
                <Icon name="reply" size={16}/>
              </button>;
              const fileStatus = item.direction !== 'outgoing' && attachmentFeedback?.peerId === view.peerId &&
                attachmentFeedback.messageId === item.messageId && (attachmentFeedback.deliveryToken === undefined ||
                  (view.kind === 'conversation' && attachmentFeedback.deliveryToken === view.deliveryToken)) ? attachmentFeedback.status : undefined;
              const preview = attachmentPreview?.peerId === view.peerId && historyKey(attachmentPreview) === key
                ? attachmentPreview : null;
              const previewExpanded = preview !== null && preview.status !== 'failed';
              const previewId = `${rowId}-attachment-preview`;
              const voiceType = previewAttachment && view.status === 'ready' ? voiceAttachmentType(item) : undefined;
              const smallKey = thumbnailPeerId ? thumbnailKey(thumbnailPeerId, item) : null;
              const thumbnail = showThumbnails && !previewExpanded && smallKey ? thumbnails.get(smallKey) : null;
              const body = item.attachment ? <div className="chat-file friends-attachment">
                <div className="member-message-text"><bdi>{item.attachment.name}</bdi>{' · '}
                  <small>{Math.ceil(item.attachment.bytes / 1024)} {t('КБ')}</small></div>
                {voiceType && <FriendsVoiceAttachment
                  key={JSON.stringify([view.peerId, view.deliveryToken, key, item.attachment.name, item.attachment.bytes, voiceType])}
                  mediaType={voiceType} byteCount={item.attachment.bytes} onClear={onClear}
                  disabled={writingConversation || searching}
                  loadPreview={() => loadCurrentVoice(view.peerId, { messageId: item.messageId, direction: item.direction ?? 'incoming' }, voiceType)}/>}
                {thumbnail && <FriendsAttachmentThumbnail thumbnail={thumbnail} bindImage={bindThumbnail}/>}
                {item.attachmentPreviewOnly && <p role="status">{t('Только миниатюра')}</p>}
                {(canDownload || canRecoverAttachment || canSaveAttachment || canPreview || canViewVideo) && <div className="friends-attachment-actions">
                  {(canViewVideo || canPreview && galleryMediaKind(item) === 'image') &&
                    <Button type="button" aria-haspopup="dialog" aria-disabled={writingConversation || searching || undefined}
                      onClick={event => openGallery(item, event.currentTarget)}>{t(canViewVideo ? 'Просмотр видео' : 'Просмотр изображения')}</Button>}
                  {canDownload && <Button type="button" aria-disabled={writingConversation || searching || undefined}
                    onClick={event => requestCurrentAttachmentDownload(item.messageId, event.currentTarget, false)}>{t('Загрузить файл')}</Button>}
                  {canRecoverAttachment && <Button type="button" aria-disabled={writingConversation || searching || undefined}
                    onClick={event => requestCurrentAttachmentDownload(item.messageId, event.currentTarget, true)}>{t('Запросить копию')}</Button>}
                  {canSaveAttachment && <Button type="button" aria-disabled={writingConversation || searching || undefined}
                    onClick={() => saveCurrentAttachment(item.messageId)}>{t('Сохранить файл')}</Button>}
                  {canPreview && <Button type="button" aria-expanded={previewExpanded} aria-controls={previewExpanded ? previewId : undefined}
                    aria-disabled={!previewExpanded && (writingConversation || searching) || undefined}
                    onClick={() => toggleAttachmentPreview({ messageId: item.messageId, direction: item.direction ?? 'incoming' })}>
                    {t(previewExpanded ? 'Закрыть' : 'Предпросмотр')}
                  </Button>}
                </div>}
                {downloadStatus === 'queued' && <p role="status">{t('Файл в очереди на загрузку.')}</p>}
                {downloadStatus === 'recovering' && <p role="status">{t('Запрос копии в очереди.')}</p>}
                {downloadStatus === 'expired' && <p role="status">{t(fileStatus === 'requesting-copy'
                  ? 'Ставим запрос копии в очередь…' : 'Срок загрузки файла истёк.')}</p>}
                {downloadStatus === 'remote' && fileStatus === 'requesting' &&
                  <p role="status">{t('Ставим файл в очередь на загрузку…')}</p>}
                {downloadStatus === 'remote' && fileStatus === 'request-failed' &&
                  <p role="alert" className="text-error">{t('Не удалось поставить файл в очередь на загрузку.')}</p>}
                {downloadStatus === 'expired' && fileStatus === 'request-copy-failed' &&
                  <p role="alert" className="text-error">{t('Не удалось запросить копию файла.')}</p>}
                {preview?.status === 'loading' && <p id={previewId} role="status">{t('Загрузка изображения…')}</p>}
                {preview?.status === 'ready' && <img id={previewId} ref={bindPreviewImage} className="friends-attachment-preview" src={preview.src}
                  alt={item.attachment.name} draggable={false} onError={() => {
                    if (previewEpoch.current !== preview.epoch) return;
                    retireAttachmentPreview();
                    setAttachmentPreview({ peerId: preview.peerId, messageId: preview.messageId,
                      direction: preview.direction, status: 'failed' });
                  }}/>}
                {preview?.status === 'failed' && <p role="alert" className="text-error">{t('Не удалось загрузить изображение.')}</p>}
                {fileStatus === 'saving' && <p role="status">{t('Сохраняем…')}</p>}
                {fileStatus === 'saved' && <p role="status">{t('Файл сохранён.')}</p>}
                {fileStatus === 'failed' && <p role="alert" className="text-error">{t('Не удалось сохранить файл.')}</p>}
              </div> : item.interactive ? <>
                <FriendsInteractiveCard title={item.text} snapshot={item.interactive}
                  onAction={view.kind === 'conversation' && view.status === 'ready' && !view.temporaryTextOnly && view.canInteract && view.updateCursor &&
                    actOnInteractiveMessage && readUpdates && onActivity ? action => void submitInteractiveAction(item, action) : undefined}
                  pending={view.kind === 'conversation' && interactiveFeedback?.token === view.deliveryToken &&
                    interactiveFeedback?.status === 'pending'}/>
                {view.kind === 'conversation' && interactiveFeedback?.token === view.deliveryToken && interactiveFeedback?.key === key &&
                  interactiveFeedback.status === 'failed' && <p className="text-error" role="alert">{t('Не удалось обновить карточку.')}</p>}
              </> :
                <div className="member-message-text" dir="auto"><MessageText text={item.text} allowRemotePreview={false}/>
                  {item.edited && <small>{t('Изменено')}</small>}</div>;
              const bookmarkAction = setBookmark && view.status === 'ready' && (item.direction !== 'outgoing' || item.canBookmark) &&
                <button type="button" className={`icon-button friends-message-bookmark${item.bookmarked ? ' is-bookmarked' : ''}`}
                  aria-label={t(item.bookmarked ? 'Удалить закладку' : 'Добавить в закладки')}
                  aria-disabled={writingConversation || searching || undefined}
                  onClick={() => {
                    if (!writingConversation && !searching) {
                      void changeBookmark({ messageId: item.messageId, direction: item.direction ?? 'incoming' }, !item.bookmarked);
                    }
                  }}>
                  <Icon name="bookmark" size={16}/>
                </button>;
              if (item.direction === 'outgoing') return <li key={key} id={rowId} {...contextHandlers} className="friends-outgoing-message">
                {view.kind === 'history' && <small>{t('Исходящее')}</small>}
                {sharedPin}{quote}
                {body}
                {view.kind === 'history' && bookmarkAction}
                {view.kind === 'conversation' && <div className="friends-outgoing-actions">
                  {bookmarkAction}
                  {replyAction}
                  {item.deliveryStatus && <FriendsDeliveryButton status={item.deliveryStatus} sending={item.sending} waitingForDevices={item.waitingForDevices} onClick={button => {
                    deliveryTrigger.current = button;
                    setDeliveryId(item.messageId);
                  }}/>}
                  {item.attachment && item.deliveryStatus === 'expired' && !item.galleryDelivery && view.status === 'ready' && view.attachmentToken &&
                    retryAttachment && open && <Button type="button" aria-disabled={writingConversation || searching || undefined}
                      onClick={event => retryCurrentAttachment(item.messageId, rowId, event.currentTarget)}>
                      {t('Повторить отправку')}
                    </Button>}
                  {!item.attachment && item.deliveryStatus === 'expired' && item.canRetryText && !canRestoreOutgoingTextDraft(item) &&
                    view.status === 'ready' && !view.temporaryTextOnly && !view.deliveryRouteMissing &&
                    view.deliveryToken && retryText && open && <>
                      <Button type="button" aria-disabled={view.retryRoutesReady !== true || writingConversation || searching || undefined}
                        onClick={event => void retryCurrentText(item.messageId, rowId, event.currentTarget)}>
                        {t('Повторить отправку')}
                      </Button>
                      {view.retryRoutesReady !== true && <small>{t('Повтор будет доступен после подтверждения маршрутов.')}</small>}
                    </>}
                  {canRestoreOutgoingTextDraft(item) && item.deliveryStatus !== 'queued' && view.status === 'ready' &&
                    view.deliveryToken && view.draftToken && restorePendingTextDraft && saveDraft && open && <Button type="button"
                      aria-disabled={writingConversation || searching || undefined}
                      onClick={() => void restoreCurrentTextDraft(item.messageId)}>
                      {t('Вернуть в черновик')}
                    </Button>}
                  {canRemoveMessage(view, item) && <button type="button"
                    className="icon-button friends-message-remove" aria-label={t('Удалить сообщение')} title={t('Удалить сообщение')}
                    aria-haspopup="dialog" aria-disabled={writingConversation || searching || undefined}
                    onClick={event => requestRemoval(event.currentTarget,
                      { messageId: item.messageId, text: item.text, direction: 'outgoing' }, event.shiftKey)}>
                    <Icon name="trash" size={16}/>
                  </button>}
                </div>}
                {view.kind === 'conversation' && attachmentRetryFeedback?.peerId === view.peerId &&
                  attachmentRetryFeedback.messageId === item.messageId && (attachmentRetryFeedback.status === 'queued'
                    ? <p role="status">{t('Файл добавлен в очередь.')}</p>
                    : <p role="alert" className="text-error">{t('Не удалось повторить отправку файла.')}</p>)}
                {view.kind === 'conversation' && draftRestoreFailure?.token === view.deliveryToken &&
                  draftRestoreFailure?.messageId === item.messageId && <p role="alert" className="text-error">
                    {t(draftRestoreFailure.draftExists ? 'Чтобы вернуть сообщение, освободите черновик.' : 'Не удалось вернуть сообщение в черновик.')}
                  </p>}
                {view.kind === 'conversation' && textRetryFailure?.token === view.deliveryToken &&
                  textRetryFailure?.messageId === item.messageId && <p role="alert" className="text-error">
                    {t('Не удалось повторить отправку сообщения.')}
                  </p>}
              </li>;
              return <li key={key} id={rowId} {...contextHandlers} dir="auto">
                {sharedPin}{quote}
                {body}
                {replyAction}
                {bookmarkAction}
                {canRemoveMessage(view, item) && <button type="button" className="icon-button friends-message-remove"
                  aria-label={t('Удалить сообщение')} title={t('Удалить сообщение')} aria-haspopup="dialog"
                  aria-disabled={writingConversation || searching || undefined}
                  onClick={event => requestRemoval(event.currentTarget, { messageId: item.messageId, text: item.text }, event.shiftKey)}>
                  <Icon name="trash" size={16}/>
                </button>}
              </li>;
            };
            const ordered = view.kind === 'conversation' ? [...view.items].reverse() : view.items;
            const boundary = view.kind === 'conversation' && view.unreadFrom != null
              ? ordered.findIndex(item => item.sequence === view.unreadFrom) : -1;
            const renderedGroups = new Set<string>();
            function renderInterval(items: readonly HistoryItem[]) {
              const keys = boundary >= 0 ? new Set(items.map(historyKey)) : undefined;
              const displayed = new Set<string>();
              return items.map(item => {
                const groupKey = attachmentGroupKey(item);
                const group = groupKey ? attachmentGroups.get(groupKey) : undefined;
                if (!group || !groupKey) return renderHistoryItem(item);
                if (displayed.has(groupKey)) return null;
                displayed.add(groupKey);
                const continuation = renderedGroups.has(groupKey);
                const key = continuation ? groupKey + ':continuation' : groupKey;
                renderedGroups.add(groupKey);
                // A gallery can straddle read and unread history. Keep each
                // part on its side without moving the divider into the card.
                const members = keys ? group.filter(member => keys.has(historyKey(member))) : group;
                const first = members[0].attachmentGroup;
                const caption = first?.index === 0 ? first.caption : undefined;
                const notice = !continuation && galleryDeliveryNotice(group);
                return <li className="friends-attachment-group" key={key}>
                  {caption && <div className="member-message-text" dir="auto"><MessageText text={caption} allowRemotePreview={false}/></div>}
                  {notice && <p role="status">{t(notice)}</p>}
                  <ol className="friends-conversations-messages">{members.map(renderHistoryItem)}</ol>
                </li>;
              });
            }
            if (boundary < 0) return renderInterval(ordered);
            return [...renderInterval(ordered.slice(0, boundary)),
              <li className="friends-conversations-unread" key="unread-boundary">{t('Новые сообщения')}</li>,
              ...renderInterval(ordered.slice(boundary))];
          })()}</ol>}
        </>}
        {view.status === 'loading' && <p role="status">{t('Загружаем историю…')}</p>}
        {view.status === 'ready' && view.cursor === null &&
          (view.kind === 'list' ? view.peers.length === 0 : view.items.length === 0) &&
          <p role="status">{t(clearMixed ? 'Сохранённых сообщений пока нет.' : 'Сохранённых входящих сообщений пока нет.')}</p>}
        {view.status === 'uninitialized' && <>
          <p role="status">{t('Защищённое хранилище для этого профиля ещё не создано.')}</p>
          <Button type="button" onClick={() => void load(listView('loading'), initialize)}>
            {t('Создать хранилище')}
          </Button>
        </>}
        {view.status === 'error' && <p role="status">{t('Локальная история недоступна.')}</p>}
        {view.status === 'error' && <Button type="button" onClick={() => void load(view)}>{t('Повторить')}</Button>}
        {view.status !== 'error' && view.cursor !== null &&
          <Button type="button" aria-disabled={view.status === 'loading' || writingConversation || searching || undefined}
            onClick={() => void load(view)}>{t('Показать ещё')}</Button>}
        {composerTyping.active && <FriendsTypingIndicator/>}
        {view.kind === 'conversation' && view.draftToken && saveDraft &&
          <FriendsDraftEditor key={JSON.stringify([view.peerId, view.restoredDraftId])} peerId={view.peerId} token={view.draftToken}
            initialText={view.draft ?? ''} save={saveDraft} send={send && sendMessage} sendToken={view.sendToken}
            draftRestoreGuard={draftRestoreGuard} draftRestorePending={draftRestorePending} focusRestoredDraft={!!view.restoredDraftId}
            onTypingInput={typingScope?.sendToken ? composerTyping.input : undefined}
            deliveryRouteMissing={view.deliveryRouteMissing === true}
            temporaryTextOnly={view.temporaryTextOnly === true}
            deliveryDiagnostics={readRelayDiagnostics && view.status === 'ready' && view.deliveryRouteMissing === true
              ? { open: openRelayDiagnostics, disabled: writingConversation || searching } : undefined}
            openRelayNodes={openMissingRelaySelection}
            queueAttachment={!view.temporaryTextOnly && queueAttachment && open ? queueCurrentAttachment : undefined}
            attachmentToken={view.temporaryTextOnly ? undefined : view.attachmentToken}
            gallery={view.status === 'ready' && !view.temporaryTextOnly && view.canSendGallery && gallery
              ? { ...gallery, select: selectGallery, ...(gallery.paste && { paste: pasteGallery }) } : undefined}
            queueVoice={!view.temporaryTextOnly && queueVoice && open && view.status === 'ready' ? queueCurrentVoice : undefined}
            prepareLinkPreview={view.status === 'ready' ? window.desktop?.prepareFriendsLinkPreview : undefined}
            createInteractive={canCreateInteractive ? openInteractiveEditor : undefined}
            reply={replyScope && replyItem ? { target: replyScope.target, text: replyItem.attachment?.name ?? replyItem.text,
              ...(replyItem.attachment && { attachment: true }) } : undefined}
            onCancelReply={() => setReplyDraft(null)}
            alternateSend={addressedChoices && { targets: addressedChoices, send: sendAlternateMessage,
              onDraftCleared: refreshAlternateAfterSavedDraft }}
            openAlternateDevices={alternateDevices && view.sendToken && !view.temporaryTextOnly
              ? trigger => openAlternatePicker('outgoing', trigger) : undefined}
            onClear={onClear} onUnavailable={close}/>}
        {editor?.kind === 'poll' && <PollDialog key={editor.token} friends={{ commit: commitInteractiveCreation }}
          onPosted={async () => {}} onClose={() => setInteractiveEditor(current => current === editor ? undefined : current)}/>}
        {editor?.kind === 'checklist' && <ChecklistDialog key={editor.token} friends={{ commit: commitInteractiveCreation }}
          onPosted={() => {}} onClose={() => setInteractiveEditor(current => current === editor ? undefined : current)}/>}
        {deliveryMessage && view.kind === 'conversation' && <FriendsDeliveryDialog key={deliveryMessage.messageId} message={deliveryMessage}
          peer={view.alias ?? view.peerId} onClose={() => setDeliveryId(null)}
          onRestoreDraft={deliveryMessage.deliveryStatus === 'queued' && deliveryMessage.waitingForDevices &&
            canRestoreOutgoingTextDraft(deliveryMessage) && view.status === 'ready' && restorePendingTextDraft && saveDraft && open
            ? () => { setDeliveryId(null); void restoreCurrentTextDraft(deliveryMessage.messageId); } : undefined}
          openRelayNodes={deliveryMessage.deliveryStatus === 'queued' && deliveryMessage.waitingForDevices
            ? openMissingRelaySelection : undefined}/>}
        {view.kind === 'conversation' && view.status === 'ready' && identityReview?.peerId === view.peerId && <Modal title={t('Сверка отпечатка друга')}
          onClose={() => { if (identityReview.status !== 'saving') closeIdentityReview(); }}
          error={identityReview.status === 'mismatch' ? t('Отпечатки не совпадают.') :
            identityReview.status === 'error' ? t('Не удалось сохранить результат сверки.') : undefined}>
          <form aria-busy={identityReview.status === 'saving' || undefined} onSubmit={event => {
            event.preventDefault();
            const fingerprint = identityReview.fingerprint.trim().toLowerCase();
            if (/^[a-f0-9]{64}$/.test(fingerprint)) void saveIdentityReview(fingerprint);
          }}>
            <p>{t('Отпечаток в сохранённом профиле друга')}</p>
            <p className="friends-conversations-peer"><bdi>{view.peerId}</bdi></p>
            <p>{t(view.identityConfirmed ? 'Отпечаток уже сверен на этом устройстве.' :
              'PawTalk запомнил ключ при первом контакте. До независимой сверки возможна подмена при первом знакомстве.')}</p>
            <p>{t('Попросите друга скопировать ID из своего профиля PawTalk и сообщить его вам по другому каналу.')}</p>
            <label>{t('Отпечаток, полученный от друга по другому каналу')}
              <input ref={identityReviewInput} dir="ltr" value={identityReview.fingerprint} autoComplete="off" spellCheck={false} maxLength={128}
                readOnly={identityReview.status === 'saving'}
                onChange={event => setIdentityReview({ ...identityReview, fingerprint: event.target.value, status: 'editing' })}/>
            </label>
            <div className="modal-actions">
              {view.identityConfirmed && <Button type="button" disabled={identityReview.status === 'saving'}
                onClick={() => void saveIdentityReview(null)}>{t('Снять подтверждение сверки')}</Button>}
              <Button type="button" disabled={identityReview.status === 'saving'} onClick={closeIdentityReview}>{t('Закрыть')}</Button>
              <Button type="submit" variant="primary" disabled={identityReview.status === 'saving' ||
                !/^[a-fA-F0-9]{64}$/.test(identityReview.fingerprint.trim())}>{t('Подтвердить сверку')}</Button>
            </div>
          </form>
        </Modal>}
        {view.kind === 'conversation' && aliasEditor &&
          <Modal title={t('Изменить псевдоним')}
            error={aliasEditor.status === 'error' ? t('Не удалось сохранить псевдоним. Попробуйте ещё раз.') : undefined}
            onClose={() => { if (!savingAlias) closeAlias(); }}>
            <form aria-busy={savingAlias || undefined} onSubmit={event => {
              event.preventDefault();
              if (aliasValue && !aliasTooLong && !invalidAliasChars) void saveAlias(aliasValue);
            }}>
              <div className="form-fields">
                <label>{t('Личный псевдоним')}
                  <input ref={aliasInput} dir="auto" value={aliasEditor.draft} readOnly={savingAlias}
                    autoComplete="off" spellCheck={false} aria-invalid={invalidAliasChars || aliasTooLong || undefined}
                    aria-describedby={id + '-alias-length ' + id + '-alias-privacy'}
                    onChange={event => setAliasEditor({ draft: event.target.value, status: 'editing' })}/>
                </label>
                <p id={id + '-alias-length'}>
                  {t(invalidAliasChars ? 'Псевдоним содержит недопустимые символы.' : 'Псевдоним должен содержать от 1 до 64 символов.')}
                </p>
                <p id={id + '-alias-privacy'}>{t('Псевдоним виден только вам на этом устройстве.')}</p>
              </div>
              <div className="modal-actions">
                {view.alias && <Button type="button" disabled={savingAlias} onClick={() => void saveAlias(null)}>
                  {t('Удалить псевдоним')}
                </Button>}
                <Button type="button" disabled={savingAlias} onClick={closeAlias}>{t('Отмена')}</Button>
                <Button type="submit" variant="primary" disabled={savingAlias || !aliasValue || aliasTooLong || invalidAliasChars}>
                  {t('Сохранить')}
                </Button>
              </div>
            </form>
          </Modal>}
      </section>}
      {searchDialog && <FriendsHistorySearch peerId={searchDialog.peerId} search={searchHistory}
        onClear={onClear} onClose={closeSearch} onUnavailable={close} onOpenResult={openSearchResult}/>}
      {bookmarksOpen && <FriendsConversationBookmarks list={readCurrentBookmarks}
        remove={setBookmark && (target => changeBookmark(target, false, true))}
        onOpen={openBookmarkedMessage} onClear={onClear} onClose={closeBookmarks}/>}
      {visualGallery && visualSelection && matchesVisualSelection(view, visualSelection) && <VideoViewer
        initial={visualGallery.index} allowDownload={!!saveAttachment} nativeDownloadOnly allowCopy={false}
        videoRef={bindVideo} imageRef={bindGalleryImage} onClose={closeGallery}
        onNavigate={index => moveGallery(visualGallery, index)} navigationDisabled={writingConversation || searching}
        items={visualGallery.items.map(item => ({ id: historyKey(item), name: item.name, image: item.kind === 'image', load: () => loadVisual(item),
          ...(item.direction === 'incoming' && saveAttachment && { downloadOriginal: () => saveVisual(item) }) }))}/>}
      {listSharedPins && pinListOpen && <FriendsSharedPinList key={pinListOpen.token} onClear={onClear}
        list={cursor => listSharedPins({ peerId: pinListOpen.peerId, token: pinListOpen.token, cursor })}
        onOpen={target => openHistoryMessage(target, paging => {
          restorePinListFocus.current = paging ? pinListOpen.trigger : null;
          setPinList(undefined);
        })}
        onClose={() => {
          restorePinListFocus.current = pinListOpen.trigger;
          setPinList(undefined);
        }}/>}
      {relationshipAction && relationship && view?.kind === 'conversation' && <FriendsRelationshipDialog
        key={view.peerId + ':' + relationshipAction} peerId={view.peerId} action={relationshipAction} onClear={onClear}
        get={peerId => runHistoryOperation(() => relationship.get(peerId))}
        change={(...args) => runHistoryOperation(() => relationship.change(...args))}
        onDismiss={restore => {
          restoreRelationshipFocus.current = restore;
          setRelationshipAction(null);
        }}
        onSuccess={close}/>}
      {showRelayDiagnostics && relayDiagnostics && <FriendsRelayDiagnosticsDialog result={relayDiagnostics.result}
        onClose={() => dismissRelayDiagnostics(relayDiagnostics.scope)}
        onRefresh={() => void refreshRelayDiagnostics(relayDiagnostics.scope)}/>}
      {showPeerProfile && peerProfile && peerProfileDialog && <FriendsPeerProfileDialog
        peerId={peerProfileDialog.peerId} {...peerProfile}
        allowShare={view?.kind === 'conversation' && !view.temporaryTextOnly}
        isCurrent={isPeerProfileCurrent}
        onLocked={close} onClose={() => dismissPeerProfile(peerProfileDialog)}/>}
      {showAlternatePicker && <FriendsAlternateDevicesDialog key={alternatePicker.mode}
        peerId={alternatePicker.peerId} sendToken={alternatePicker.sendToken} {...alternateAccess}
        isCurrent={isAlternatePickerCurrent} onLocked={close}
        onAccepted={() => setAlternateNotice(previous => previous && previous.peerId === alternatePicker.peerId &&
          previous.token === alternatePicker.sendToken ? { ...previous, count: Math.max(0, previous.count - 1) } : previous)}
        onClose={() => {
          if (isAlternatePickerCurrent()) restoreAlternateFocus.current = alternatePicker.trigger;
          setAlternatePicker(undefined);
        }}/>}
      {notificationsOpen && notifications && view?.kind === 'conversation' && <FriendsNotificationDialog key={view.peerId} peerId={view.peerId}
        get={peerId => runHistoryOperation(() => notifications.get(peerId))}
        set={(...args) => runHistoryOperation(() => notifications.set(...args))}
        readReceipts={readReceipts && {
          get: peerId => runHistoryOperation(() => readReceipts.get(peerId)),
          set: (peerId, mode) => runHistoryOperation(() => readReceipts.set(peerId, mode)),
        }}
        onClear={onClear} onPrivacyDismiss={dismissNotifications} onClose={() => {
          restoreNotificationsFocus.current = true;
          setNotificationsOpen(false);
        }}/>}
      {messageMenu && messageActions.length > 0 && <ContextMenu x={messageMenu.x} y={messageMenu.y}
        anchor={messageMenu.anchor} items={messageActions}
        onClose={() => setMessageMenu(null)}/>}
      {textMutation && view?.kind === 'conversation' && view.deliveryToken === textMutation.token &&
        <Modal title={t(textMutation.action === 'edit' ? 'Редактировать сообщение' : 'Удалить у всех')}
          onClose={() => { if (!writingConversation) closeTextMutation(); }}
          error={textMutation.failed ? t('Не удалось отправить изменение сообщения.') : undefined}>
          <form onSubmit={event => { event.preventDefault(); void commitTextMutation(); }}>
            {textMutation.action === 'edit' ? <label>{t('Текст сообщения')}
              <textarea autoFocus value={textMutation.text} maxLength={4096} rows={4} disabled={writingConversation}
                onChange={event => setTextMutation({ ...textMutation, text: event.target.value, failed: undefined })}/>
            </label> : <p>{t('Paw отправит удаление участнику диалога. Ранее сделанные копии могут остаться.')}</p>}
            <div className="modal-actions">
              <Button type="button" disabled={writingConversation} onClick={closeTextMutation}>{t('Отмена')}</Button>
              <Button type="submit" variant={textMutation.action === 'delete' ? 'danger' : 'primary'}
                disabled={writingConversation || (textMutation.action === 'edit' && (!textMutation.text.trim() ||
                  new TextEncoder().encode(textMutation.text).length > 4096))}>
                {t(textMutation.action === 'delete' ? 'Удалить у всех' : 'Сохранить')}
              </Button>
            </div>
          </form>
        </Modal>}
      {removal && <Modal title={t(removal.target ? 'Удалить сообщение' : clearHistoryLabel)}
        className={removal.target ? 'friends-message-removal' : 'friends-history-clearing'}
        onClose={() => { if (!writingConversation) closeRemoval(); }}
        error={removal.status === 'error' ? t(removal.target ? 'Не удалось удалить сообщение. Попробуйте ещё раз.' :
          'Не удалось очистить историю. Попробуйте ещё раз.') : undefined}>
        {removal.status === 'refreshing' ? <p role="status">{t('Загружаем историю…')}</p> : <>
          <p>{t(removal.target ? 'Сообщение будет удалено только из истории на этом устройстве.' :
            clearHistoryLabel === 'Очистить входящие сообщения' ? 'Входящие сообщения будут удалены из истории на этом устройстве.' :
              'История диалога будет удалена только на этом устройстве.')}</p>
          {(removal.target ? removal.target.direction === 'outgoing' : clearMixed) &&
            <p>{t('Сообщения в очереди по-прежнему могут быть отправлены.')}</p>}
          {removal.target && <blockquote className="friends-message-removal-preview" dir="auto">{removal.target.text}</blockquote>}
        </>}
        <div className="modal-actions">
          <Button autoFocus type="button" disabled={writingConversation} onClick={closeRemoval}>{t('Отмена')}</Button>
          <Button variant="danger" type="button" disabled={writingConversation}
            onClick={() => void removeFromHistory()}>{t(removal.target ? 'Удалить' : clearHistoryLabel)}</Button>
        </div>
      </Modal>}
    </div>
  </>;
}
