import { useCallback, useEffect, useLayoutEffect, useRef, useState, type Ref } from 'react';
import { flushSync } from 'react-dom';
import { FriendsConversations, type FriendsHistoryAccess } from './FriendsConversations';
import { createFriendsTypingDesktopAccess } from './FriendsTypingDesktop';
import type { FriendsTypingAccess } from './FriendsTyping';
import { FriendsDirectory } from './FriendsDirectory';
import { FriendsContactCardVerifier, FriendsOwnContactCard, type FriendsFirstContactAccess, type FriendsOwnInvitationAccess, type FriendsRelayChoiceAccess } from './FriendsContactCardDialog';
import { FriendsRailHistorySearch } from './FriendsHistorySearch';
import { FriendsNotificationDialog } from './FriendsNotificationDialog';
import { FriendsProfileDetails, type FriendsProfileDetailsAccess } from './FriendsProfileDetails';
import { PawLockSettings, type PawLockSettingsAccess } from './PawLockSettings';
import { FriendsDeviceRoster, type FriendsDeviceRosterAccess } from './FriendsDeviceRoster';
import { FriendsDeviceLinkDialog, type FriendsDeviceLinkAccess } from './FriendsDeviceLinkDialog';
import { FriendsRelayNodes, type FriendsRelayDenylistAccess, type FriendsCommunityHostPinAccess } from './FriendsRelayNodes';
import type { FriendsRelayInvitationAccess } from './FriendsRelayInvitationDialog';
import type { FriendsRelayCandidateAccess } from './FriendsRelayCandidateDialog';
import { FriendsRelationshipDialog, type FriendsRelationshipAccess } from './FriendsRelationshipDialog';
import { shortFriendsId } from './friendsDisplayId';
import { t } from './i18n';
import { Button } from './ui/Button';

type ProfileState =
  | { status: 'loading' | 'missing' | 'creating' }
  | { status: 'load-error' | 'create-error'; protectionIssue: 'unavailable' | 'format' | 'recovery' | null }
  | { status: 'ready' | 'recovered'; profileId: string; focusId: boolean };

function protectionIssue(error: unknown): 'unavailable' | 'format' | 'recovery' | null {
  const message = error instanceof Error ? error.message : '';
  if (message.includes('FRIENDS_DPAPI_VERSION')) return 'format';
  if (message.includes('FRIENDS_DPAPI_CORRUPT') || message.includes('FRIENDS_DPAPI_UNSEAL_FAILED') ||
      message.includes('FRIENDS_ROOT_INVALID')) return 'recovery';
  if (message.includes('SECURE_STORAGE_UNAVAILABLE') || message.includes('FRIENDS_DPAPI_UNAVAILABLE') ||
      message.includes('FRIENDS_LEGACY_UNAVAILABLE')) return 'unavailable';
  return null;
}

type FriendsProfileAccess = {
  load(): Promise<PublicFriendsIdentity | null>;
  details?: FriendsProfileDetailsAccess;
  pawLock?: PawLockSettingsAccess;
  deviceRoster?: FriendsDeviceRosterAccess;
  linkDevice?: FriendsDeviceLinkAccess;
  recovery?: NonNullable<NonNullable<Window['desktop']>['friendsIdentityRecovery']>;
  firstDevice?: {
    preview(profileId: string): Promise<FriendsFirstDeviceSetupPreview>;
    apply(token: string): Promise<FriendsFirstDeviceSetupResult>;
  };
  history?: FriendsHistoryAccess;
  typing?: FriendsTypingAccess;
  directory?: {
    contacts: NonNullable<NonNullable<Window['desktop']>['listFriendsContacts']>;
    requests: NonNullable<NonNullable<Window['desktop']>['listFriendsRequests']>;
    resolveRequest?: NonNullable<NonNullable<Window['desktop']>['resolveFriendsRequest']>;
    cancelLocalRequest?: NonNullable<NonNullable<Window['desktop']>['cancelFriendsUnstagedRequest']>;
    onClear(callback: () => void): () => void;
    onChanged?(callback: () => void): () => void;
  };
  blocked?: FriendsRelationshipAccess & {
    list: NonNullable<NonNullable<Window['desktop']>['listFriendsBlocked']>;
    onClear(callback: () => void): () => void;
  };
  create(): Promise<PublicFriendsIdentity>;
  copy?(profileId: string): Promise<void>;
  copyContactCard?(profileId: string): Promise<void>;
  showContactCard?: NonNullable<NonNullable<Window['desktop']>['showFriendsContactCard']>;
  copyShownContactCard?: NonNullable<NonNullable<Window['desktop']>['copyShownFriendsContactCard']>;
  ownInvites?: FriendsOwnInvitationAccess;
  inspectContactCard?(text: string): Promise<FriendsContactCardPreview>;
  relayChoices?: FriendsRelayChoiceAccess;
  relayNodes?: NonNullable<NonNullable<Window['desktop']>['listFriendsRelaySelections']>;
  communityHostPin?: FriendsCommunityHostPinAccess;
  probeRelayNode?: NonNullable<NonNullable<Window['desktop']>['probeFriendsRelaySelection']>;
  relayDenylist?: FriendsRelayDenylistAccess;
  copyRelayReport?: NonNullable<NonNullable<Window['desktop']>['copyFriendsRelayReport']>;
  relayInvitation?: FriendsRelayInvitationAccess;
  relayCandidates?: FriendsRelayCandidateAccess;
  firstContact?: FriendsFirstContactAccess;
  onPrivacyClear?(callback: () => void): () => void;
};

export function getFriendsProfileAccess(): FriendsProfileAccess | null {
  const { getFriendsIdentity, createFriendsIdentity, friendsIdentityRecovery, copyChatText, copyFriendsProfileId, copyFriendsContactCard, inspectFriendsContactCard,
    getFriendsProfileDetails, setFriendsProfileDetails, getFriendsPeerProfile, shareFriendsProfile, getFriendsProfilePublication,
    friendsFirstDeviceSetupPreview, friendsFirstDeviceSetupApply, listFriendsOwnDevices, renameFriendsOwnDevice, revokeFriendsOwnDevice,
    listFriendsOwnDeviceRelays, applyFriendsOwnDeviceRelay, signPersistentOwnDeviceTransportVote,
    signPersistentOwnDeviceContentVote, checkPersistentOwnPreviewConsent, queuePersistentOwnPreviewTransfer,
    checkPersistentOwnTextConsent, queuePersistentOwnTextTransfer,
    friendsOwnPresenceReviewAvailable, previewFriendsOwnPresenceRequest, confirmFriendsOwnPresenceRequest, cancelFriendsOwnPresenceRequest,
    friendsPresenceAssignmentAvailable, assignFriendsPresencePublisher,
    publishFriendsOwnRoster, refreshFriendsOwnRoster, renewFriendsOwnRoster, issueFriendsRosterTransfer, acceptFriendsRosterTransfer, linkFriendsDevice,
    showFriendsContactCard, copyShownFriendsContactCard,
    listFriendsOwnInviteRoutes, listFriendsOwnInvites, issueFriendsOwnInvite, revokeFriendsOwnInvite,
    previewFriendsFirstContact, queueFriendsFirstContact,
    previewFriendsRelayChoices, previewFriendsRelayRevocation, applyFriendsRelayChoice, listFriendsRelaySelections, probeFriendsRelaySelection,
    readFriendsCommonCommunityHostPin, installFriendsCommonCommunityHostPin,
    readFriendsCommonCommunityAvailability,
    activateFriendsCommonCommunity, revokeFriendsCommonCommunity, readFriendsCommonCommunityCard,
    listFriendsRelayCandidates, checkFriendsRelayCandidate, confirmFriendsRelayCandidate, offerFriendsRelayCandidate,
    readFriendsRelayDenylist, changeFriendsRelayDenylist, setFriendsRelayAutoAdd, copyFriendsRelayReport,
    friendsRelayEnrollmentPreview, friendsRelayEnrollmentApply, friendsRelayInvitationPreview, friendsRelayInvitationApply,
    copyFriendsMessageText, saveFriendsAttachment, previewFriendsAttachment, queueFriendsAttachment, retryFriendsAttachment,
    requestFriendsAttachmentDownload,
    actOnFriendsInteractiveMessage, createFriendsInteractiveMessage,
    getFriendsSystemAccess, onFriendsSystemAccessChanged, getPawLockSettings, changePawLockSettings,
    lockPaw, openPawWindowsSignInSettings,
    openFriendsConversation, resumeFriendsConversation, markFriendsConversationRead, setFriendsContactAlias, setFriendsContactIdentityConfirmation,
    setFriendsContactFavorite, setFriendsContactHidden, saveFriendsDraft, sendFriendsConversation, readFriendsDeliveryStatuses, retryFriendsText, restoreFriendsPendingTextDraft, mutateFriendsText,
    setFriendsSharedPin, readFriendsSharedPins, listFriendsSharedPins,
    listFriendsAlternateDevices, requestFriendsAlternateDevice, listFriendsAlternateInvitations, acceptFriendsAlternateInvitation,
    listFriendsAlternateSendTarget, sendFriendsAlternateText, listFriendsStandbySendTarget, sendFriendsStandbyText,
    readFriendsRelayDiagnostics,
    getFriendsGalleryDraft, selectFriendsGallery, pasteFriendsGallery, removeFriendsGalleryAttachment, cancelFriendsGallery, sendFriendsGallery, closeFriendsGalleryAudience,
    readFriendsConversationUpdates, searchFriendsHistory, removeFriendsHistoryMessage,
    clearFriendsHistory, setFriendsMessageBookmark, listFriendsMessageBookmarks,
    onFriendsDirectoryChanged, getFriendsNotificationPreferences, setFriendsNotificationPreferences,
    getFriendsReadReceiptPreferences, setFriendsReadReceiptPreferences,
    getFriendsRelationship, changeFriendsRelationship, listFriendsBlocked,
    listFriendsConversations, readFriendsHistory, listFriendsContacts, listFriendsRequests, resolveFriendsRequest,
    cancelFriendsUnstagedRequest,
    initializeFriendsStorage, onFriendsHistoryCleared } = window.desktop ?? {};
  const relationship = getFriendsRelationship && changeFriendsRelationship
    ? { get: getFriendsRelationship, change: changeFriendsRelationship } : undefined;
  return typeof getFriendsIdentity === 'function' && typeof createFriendsIdentity === 'function'
    ? {
      load: getFriendsIdentity, create: createFriendsIdentity,
      pawLock: getPawLockSettings && changePawLockSettings && lockPaw && openPawWindowsSignInSettings
        ? { get: getPawLockSettings, change: changePawLockSettings, lock: lockPaw,
          openSignIn: openPawWindowsSignInSettings } : undefined,
      details: getFriendsProfileDetails && setFriendsProfileDetails && onFriendsHistoryCleared
        ? { get: getFriendsProfileDetails, set: setFriendsProfileDetails, onClear: onFriendsHistoryCleared } : undefined,
      firstDevice: friendsFirstDeviceSetupPreview && friendsFirstDeviceSetupApply
        ? { preview: friendsFirstDeviceSetupPreview, apply: friendsFirstDeviceSetupApply } : undefined,
      deviceRoster: listFriendsOwnDevices && onFriendsHistoryCleared
        ? { list: listFriendsOwnDevices, rename: renameFriendsOwnDevice, revoke: revokeFriendsOwnDevice,
          publish: publishFriendsOwnRoster, refreshRoster: refreshFriendsOwnRoster, renewRoster: renewFriendsOwnRoster,
          issueTransfer: issueFriendsRosterTransfer, acceptTransfer: acceptFriendsRosterTransfer,
          listRelays: listFriendsOwnDeviceRelays, applyRelay: applyFriendsOwnDeviceRelay,
          signTransportVote: signPersistentOwnDeviceTransportVote,
          signContentVote: signPersistentOwnDeviceContentVote,
          checkPreviewConsent: checkPersistentOwnPreviewConsent,
          queuePreviewTransfer: queuePersistentOwnPreviewTransfer,
          checkTextConsent: checkPersistentOwnTextConsent,
          queueTextTransfer: queuePersistentOwnTextTransfer,
          presenceAssignment: friendsPresenceAssignmentAvailable && assignFriendsPresencePublisher
            ? { available: friendsPresenceAssignmentAvailable, apply: assignFriendsPresencePublisher } : undefined,
          presenceReview: friendsOwnPresenceReviewAvailable && previewFriendsOwnPresenceRequest &&
              confirmFriendsOwnPresenceRequest && cancelFriendsOwnPresenceRequest
            ? { available: friendsOwnPresenceReviewAvailable, preview: previewFriendsOwnPresenceRequest,
              confirm: confirmFriendsOwnPresenceRequest, cancel: cancelFriendsOwnPresenceRequest } : undefined,
          onClear: onFriendsHistoryCleared } : undefined,
      linkDevice: linkFriendsDevice,
      recovery: friendsIdentityRecovery,
      copy: copyFriendsProfileId ?? (!getFriendsSystemAccess && !onFriendsSystemAccessChanged ? copyChatText : undefined),
      copyContactCard: copyFriendsContactCard, inspectContactCard: inspectFriendsContactCard,
      showContactCard: showFriendsContactCard, copyShownContactCard: copyShownFriendsContactCard,
      ownInvites: listFriendsOwnInviteRoutes && listFriendsOwnInvites && issueFriendsOwnInvite && revokeFriendsOwnInvite
        ? { listRoutes: listFriendsOwnInviteRoutes, listInvites: listFriendsOwnInvites, issue: issueFriendsOwnInvite, revoke: revokeFriendsOwnInvite }
        : undefined,
      firstContact: previewFriendsFirstContact && queueFriendsFirstContact
        ? { preview: previewFriendsFirstContact, queue: queueFriendsFirstContact } : undefined,
      relayChoices: previewFriendsRelayChoices && previewFriendsRelayRevocation && applyFriendsRelayChoice
        ? { preview: previewFriendsRelayChoices, revoke: previewFriendsRelayRevocation, apply: applyFriendsRelayChoice,
          enrollment: friendsRelayEnrollmentPreview && friendsRelayEnrollmentApply
            ? { preview: friendsRelayEnrollmentPreview, apply: friendsRelayEnrollmentApply } : undefined } : undefined,
      relayNodes: onFriendsHistoryCleared ? listFriendsRelaySelections : undefined,
      communityHostPin: onFriendsHistoryCleared && readFriendsCommonCommunityHostPin && installFriendsCommonCommunityHostPin
        ? { read: readFriendsCommonCommunityHostPin, install: installFriendsCommonCommunityHostPin,
          ...(readFriendsCommonCommunityAvailability && activateFriendsCommonCommunity &&
            revokeFriendsCommonCommunity && readFriendsCommonCommunityCard && {
            available: readFriendsCommonCommunityAvailability,
            activate: activateFriendsCommonCommunity, revoke: revokeFriendsCommonCommunity,
            card: readFriendsCommonCommunityCard }) } : undefined,
      probeRelayNode: onFriendsHistoryCleared ? probeFriendsRelaySelection : undefined,
      relayDenylist: readFriendsRelayDenylist && changeFriendsRelayDenylist && onFriendsHistoryCleared
        ? { read: readFriendsRelayDenylist, change: changeFriendsRelayDenylist, setAutoAdd: setFriendsRelayAutoAdd } : undefined,
      copyRelayReport: onFriendsHistoryCleared ? copyFriendsRelayReport : undefined,
      relayInvitation: onFriendsHistoryCleared && friendsRelayInvitationPreview && friendsRelayInvitationApply
        ? { preview: friendsRelayInvitationPreview, apply: friendsRelayInvitationApply } : undefined,
      relayCandidates: onFriendsHistoryCleared && listFriendsRelayCandidates
        ? { list: listFriendsRelayCandidates, check: checkFriendsRelayCandidate, confirm: confirmFriendsRelayCandidate,
          offer: offerFriendsRelayCandidate } : undefined,
      onPrivacyClear: onFriendsHistoryCleared,
      directory: listFriendsContacts && listFriendsRequests && onFriendsHistoryCleared
        ? { contacts: listFriendsContacts, requests: listFriendsRequests, resolveRequest: resolveFriendsRequest,
          cancelLocalRequest: cancelFriendsUnstagedRequest, onClear: onFriendsHistoryCleared,
          onChanged: onFriendsDirectoryChanged } : undefined,
      blocked: relationship && listFriendsBlocked && onFriendsHistoryCleared
        ? { ...relationship, list: listFriendsBlocked, onClear: onFriendsHistoryCleared } : undefined,
      typing: createFriendsTypingDesktopAccess(window.desktop),
      history: listFriendsConversations && readFriendsHistory && onFriendsHistoryCleared
        ? { list: listFriendsConversations, read: readFriendsHistory, initialize: initializeFriendsStorage,
          open: openFriendsConversation, resume: resumeFriendsConversation, setAlias: setFriendsContactAlias,
          setIdentityConfirmation: setFriendsContactIdentityConfirmation,
          markRead: markFriendsConversationRead, setFavorite: setFriendsContactFavorite, setHidden: setFriendsContactHidden,
          saveDraft: saveFriendsDraft, send: sendFriendsConversation, readDelivery: readFriendsDeliveryStatuses,
          retryText: retryFriendsText, restorePendingTextDraft: restoreFriendsPendingTextDraft, mutateText: mutateFriendsText,
          setSharedPin: setFriendsSharedPin, readSharedPins: readFriendsSharedPins, listSharedPins: listFriendsSharedPins,
          alternateDevices: listFriendsAlternateDevices && requestFriendsAlternateDevice
            ? { list: listFriendsAlternateDevices, request: requestFriendsAlternateDevice } : undefined,
          alternateInvitations: listFriendsAlternateInvitations && acceptFriendsAlternateInvitation
            ? { list: listFriendsAlternateInvitations, accept: acceptFriendsAlternateInvitation } : undefined,
          alternateSend: listFriendsAlternateSendTarget && sendFriendsAlternateText
            ? { list: listFriendsAlternateSendTarget, send: sendFriendsAlternateText } : undefined,
          standbySend: listFriendsStandbySendTarget && sendFriendsStandbyText
            ? { list: listFriendsStandbySendTarget, send: sendFriendsStandbyText } : undefined,
          readRelayDiagnostics: readFriendsRelayDiagnostics,
          peerProfile: getFriendsPeerProfile && shareFriendsProfile
            ? { get: getFriendsPeerProfile, share: shareFriendsProfile, getPublication: getFriendsProfilePublication,
              onChanged: onFriendsDirectoryChanged } : undefined,
          readUpdates: readFriendsConversationUpdates, onActivity: onFriendsDirectoryChanged,
          search: searchFriendsHistory, removeMessage: removeFriendsHistoryMessage, clearHistory: clearFriendsHistory,
          copyText: copyFriendsMessageText, saveAttachment: saveFriendsAttachment, queueAttachment: queueFriendsAttachment,
          gallery: getFriendsGalleryDraft && selectFriendsGallery && removeFriendsGalleryAttachment && cancelFriendsGallery && sendFriendsGallery
            ? { get: getFriendsGalleryDraft, select: selectFriendsGallery, paste: pasteFriendsGallery, remove: removeFriendsGalleryAttachment,
              cancel: cancelFriendsGallery, send: sendFriendsGallery, close: closeFriendsGalleryAudience, onChanged: onFriendsDirectoryChanged } : undefined,
          actOnInteractiveMessage: actOnFriendsInteractiveMessage,
          createInteractiveMessage: createFriendsInteractiveMessage,
          retryAttachment: retryFriendsAttachment, previewAttachment: previewFriendsAttachment,
          downloadAttachment: requestFriendsAttachmentDownload,
          setBookmark: setFriendsMessageBookmark, listBookmarks: listFriendsMessageBookmarks,
          notifications: getFriendsNotificationPreferences && setFriendsNotificationPreferences
            ? { get: getFriendsNotificationPreferences, set: setFriendsNotificationPreferences,
              readReceipts: getFriendsReadReceiptPreferences && setFriendsReadReceiptPreferences
                ? { get: getFriendsReadReceiptPreferences, set: setFriendsReadReceiptPreferences } : undefined } : undefined,
          relationship,
          onClear: onFriendsHistoryCleared } : undefined,
    }
    : null;
}

type CopyTarget = 'id' | 'card';
type CopyStatus = { status: 'idle' | 'copied' } | { status: 'copying' | 'error'; target: CopyTarget };

export type FriendsPage = 'friends' | 'requests' | 'add-contact' | 'blocked' | 'profile' | 'relay-nodes';

export function FriendsProfile({ load, create, recovery, copy, copyContactCard, inspectContactCard, showContactCard, copyShownContactCard, ownInvites, onPrivacyClear, relayChoices, relayNodes, communityHostPin, firstContact, firstDevice,
  probeRelayNode, relayDenylist, copyRelayReport, relayInvitation, relayCandidates, details, pawLock, deviceRoster, linkDevice, history, typing, directory, blocked, page, headingRef, onCreated, onOpenFriends,
  onOpenRelayNodes, onLeaveRelayNodes, railSearchHost, railDirectoryHost, notificationTarget, onNotificationHandled }: FriendsProfileAccess & {
  page: FriendsPage;
  headingRef?: Ref<HTMLHeadingElement>;
  railSearchHost?: HTMLElement | null;
  railDirectoryHost?: HTMLElement | null;
  notificationTarget?: { peerId: string; messageId: string };
  onNotificationHandled?(messageId: string): void;
  onCreated(): void;
  onOpenFriends?(): void;
  onOpenRelayNodes?(): void;
  onLeaveRelayNodes?(): void;
}) {
  const [state, setState] = useState<ProfileState>({ status: 'loading' });
  const [attempt, setAttempt] = useState(0);
  const [copyStatus, setCopyStatus] = useState<CopyStatus>({ status: 'idle' });
  const [inspectingContactCard, setInspectingContactCard] = useState(false);
  const [showingOwnCard, setShowingOwnCard] = useState(false);
  const [linkingDevice, setLinkingDevice] = useState(false);
  const [acceptedPeer, setAcceptedPeer] = useState<string>();
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [conversationOperation, setConversationOperation] = useState<'idle' | 'in-conversation' | 'awaiting-navigation'>('idle');
  const createPending = useRef(false);
  const recoveryPending = useRef(false);
  const [recoveryError, setRecoveryError] = useState<string>();
  const copyPending = useRef(false);
  const profileInput = useRef<HTMLInputElement>(null);
  const fullProfileId = useRef<HTMLDetailsElement>(null);
  const inspectButton = useRef<HTMLButtonElement>(null);
  const restoreInspectFocus = useRef(false);
  const ownCardTrigger = useRef<HTMLButtonElement | null>(null);
  const restoreOwnCardFocus = useRef(false);
  const notificationsTrigger = useRef<HTMLButtonElement | null>(null);
  const restoreNotificationsFocus = useRef(false);
  const deviceLinkTrigger = useRef<HTMLButtonElement | null>(null);
  const restoreDeviceLinkFocus = useRef(false);
  const persistReadMark = history?.markRead;
  const persistFavorite = history?.setFavorite;
  const persistHidden = history?.setHidden;
  const searchHistory = history?.search;
  const notifications = history?.notifications;
  const readReceipts = notifications?.readReceipts;
  const runConversationOperation = useCallback(async <Result,>(operation: () => Promise<Result>): Promise<Result> => {
    // A navigation click can commit before the scheduled frame's other state updates.
    flushSync(() => setConversationOperation('in-conversation'));
    try {
      return await operation();
    } finally {
      setConversationOperation('idle');
    }
  }, []);
  const markRead = useCallback(async (token: string) =>
    persistReadMark ? runConversationOperation(() => persistReadMark(token)) : { status: 'unavailable' as const },
  [persistReadMark, runConversationOperation]);
  const setFavorite = useCallback(async (peerId: string, favorite: boolean) =>
    persistFavorite ? runConversationOperation(() => persistFavorite(peerId, favorite)) : { status: 'unavailable' as const },
  [persistFavorite, runConversationOperation]);
  const setHidden = useCallback(async (peerId: string, hidden: boolean) =>
    persistHidden ? runConversationOperation(() => persistHidden(peerId, hidden)) : { status: 'unavailable' as const },
  [persistHidden, runConversationOperation]);
  const search = useCallback<NonNullable<FriendsHistoryAccess['search']>>(async (...args) =>
    searchHistory ? runConversationOperation(() => searchHistory(...args)) : { status: 'unavailable' },
  [searchHistory, runConversationOperation]);
  const dismissNotifications = useCallback(() => {
    restoreNotificationsFocus.current = false;
    notificationsTrigger.current = null;
    setNotificationsOpen(false);
  }, []);
  const dismissOwnCard = useCallback(() => {
    restoreOwnCardFocus.current = false;
    ownCardTrigger.current = null;
    setShowingOwnCard(false);
  }, []);
  const dismissDeviceLink = useCallback(() => {
    restoreDeviceLinkFocus.current = false;
    deviceLinkTrigger.current = null;
    setLinkingDevice(false);
  }, []);

  useLayoutEffect(() => {
    if (page !== 'profile') {
      dismissNotifications();
      dismissOwnCard();
      dismissDeviceLink();
      restoreInspectFocus.current = false;
      setInspectingContactCard(false);
    }
  }, [dismissDeviceLink, dismissNotifications, dismissOwnCard, page]);
  useLayoutEffect(() => {
    if (showingOwnCard) return;
    if (restoreOwnCardFocus.current) ownCardTrigger.current?.focus();
    restoreOwnCardFocus.current = false;
    ownCardTrigger.current = null;
  }, [showingOwnCard]);
  useEffect(() => {
    if (notificationsOpen) return;
    if (restoreNotificationsFocus.current) notificationsTrigger.current?.focus();
    restoreNotificationsFocus.current = false;
    notificationsTrigger.current = null;
  }, [notificationsOpen]);
  useEffect(() => {
    if (linkingDevice) return;
    if (restoreDeviceLinkFocus.current) deviceLinkTrigger.current?.focus();
    restoreDeviceLinkFocus.current = false;
    deviceLinkTrigger.current = null;
  }, [linkingDevice]);

  function openDeviceLink(trigger: HTMLButtonElement) {
    deviceLinkTrigger.current = trigger;
    setLinkingDevice(true);
  }

  useLayoutEffect(() => {
    if (page !== 'friends' && conversationOperation === 'in-conversation') setConversationOperation('awaiting-navigation');
  }, [page, conversationOperation]);
  useLayoutEffect(() => {
    if (page !== 'requests') setAcceptedPeer(undefined);
  }, [page]);

  useEffect(() => {
    let active = true;
    void load().then(identity => {
      if (!active) return;
      setState(identity
        ? { status: identity.recoveryRequired ? 'recovered' : 'ready', profileId: identity.profileId, focusId: false }
        : { status: 'missing' });
    }, error => {
      if (active) setState({ status: 'load-error', protectionIssue: protectionIssue(error) });
    });
    return () => { active = false; };
  }, [load, attempt]);

  useLayoutEffect(() => {
    if ((state.status === 'ready' || state.status === 'recovered') && state.focusId) {
      if (state.status === 'ready') fullProfileId.current?.setAttribute('open', '');
      profileInput.current?.focus();
      profileInput.current?.select();
    }
  }, [state]);

  async function createProfile(button: HTMLButtonElement) {
    if (createPending.current) return;
    createPending.current = true;
    setState({ status: 'creating' });
    try {
      const { profileId, recoveryRequired } = await create();
      const focusId = document.activeElement === button;
      setState({ status: recoveryRequired ? 'recovered' : 'ready', profileId, focusId });
      if (focusId) onCreated();
    } catch (error) {
      setState({ status: 'create-error', protectionIssue: protectionIssue(error) });
    } finally {
      createPending.current = false;
    }
  }

  async function useRecovery(...request: FriendsIdentityRecoveryRequest) {
    if (!recovery || recoveryPending.current) return;
    recoveryPending.current = true;
    setRecoveryError(undefined);
    try {
      const result = await recovery(...request);
      if (result.status === 'recovered') setState({ status: 'recovered', profileId: result.profileId, focusId: true });
      else if (result.status === 'invalid-code') setRecoveryError('Скопируйте свой код восстановления Paw и повторите попытку.');
      else if (result.status === 'unavailable') setRecoveryError(request[0] === 'show'
        ? 'Код доступен на устройстве, где хранится корневой ключ профиля.' : 'Не удалось восстановить профиль Paw.');
    } catch {
      setRecoveryError('Защищённое хранилище недоступно.');
    } finally {
      recoveryPending.current = false;
    }
  }

  useLayoutEffect(() => {
    if (!inspectingContactCard && restoreInspectFocus.current) {
      restoreInspectFocus.current = false;
      inspectButton.current?.focus();
    }
  }, [inspectingContactCard]);

  async function copyProfile(profileId: string, target: CopyTarget) {
    const copyValue = target === 'card' ? copyContactCard : copy;
    if (!copyValue || copyPending.current) return;
    copyPending.current = true;
    setCopyStatus({ status: 'copying', target });
    try {
      await copyValue(profileId);
      setCopyStatus({ status: 'copied' });
    } catch {
      if (target === 'id') fullProfileId.current?.setAttribute('open', '');
      setCopyStatus({ status: 'error', target });
    } finally {
      copyPending.current = false;
    }
  }

  const title = page === 'profile' ? 'Личный профиль PawTalk' : page === 'requests' ? 'Запросы' :
    page === 'add-contact' ? 'Добавить контакт' : page === 'blocked' ? 'Заблокированные' : page === 'relay-nodes' ? 'Узлы' : 'Друзья';
  const waitForConversation = ((page === 'requests' || page === 'blocked') && conversationOperation !== 'idle') ||
    (page === 'friends' && conversationOperation === 'awaiting-navigation');

  return <section className="home-friends-profile" aria-labelledby="home-friends-title">
    <h1 id="home-friends-title" ref={headingRef} tabIndex={-1}>{t(title)}</h1>
    <div className="form-fields">
      {state.status === 'loading' && <p role="status">{t('Загружаем личный профиль…')}</p>}
      {(state.status === 'load-error' || state.status === 'create-error') &&
        <p className="text-error" role="alert">{state.protectionIssue === 'unavailable'
          ? t('Защита личного профиля недоступна на этом устройстве. Повторите после восстановления приложения.')
          : state.protectionIssue === 'format'
            ? t('Формат защищённого личного профиля не поддерживается этой версией PawTalk. Обновите приложение.')
            : state.protectionIssue === 'recovery'
              ? t('Не удалось открыть защищённый личный профиль. Данные сохранены; обратитесь к восстановлению.')
              : t(state.status === 'load-error' ? 'Не удалось загрузить личный профиль.' : 'Не удалось создать личный профиль.')}</p>}
      {state.status === 'load-error' && (state.protectionIssue === null || state.protectionIssue === 'unavailable') && <Button type="button" onClick={() => {
        setState({ status: 'loading' });
        setAttempt(value => value + 1);
      }}>{t('Повторить')}</Button>}
      {(state.status === 'missing' || state.status === 'creating' || state.status === 'create-error') &&
        <Button type="button" aria-disabled={state.status === 'creating' || undefined}
          onClick={event => void createProfile(event.currentTarget)}>
          {t(state.status === 'creating' ? 'Создаём личный профиль…' : 'Создать личный профиль')}
        </Button>}
      {state.status === 'missing' && linkDevice && <Button type="button" aria-haspopup="dialog" onClick={event => openDeviceLink(event.currentTarget)}>
        {t('Подключить профиль Paw')}
      </Button>}
      {state.status === 'missing' && recovery && <Button type="button" aria-haspopup="dialog" onClick={() => void useRecovery('restore')}>
        {t('Восстановить Paw по коду из буфера обмена')}
      </Button>}
      {state.status === 'recovered' && <>
        <label>{t('ID профиля')}<input ref={profileInput} value={state.profileId} readOnly onFocus={event => event.currentTarget.select()}/></label>
        <p role="status">{t('Профиль Paw восстановлен. Для переписки потребуется авторизовать это устройство отдельно.')}</p>
        {linkDevice && <Button type="button" aria-haspopup="dialog" onClick={event => openDeviceLink(event.currentTarget)}>
          {t('Авторизовать это устройство Paw')}
        </Button>}
      </>}
      {recovery && (state.status === 'recovered' || (state.status === 'ready' && page === 'profile')) &&
        <Button type="button" aria-haspopup="dialog" onClick={() => void useRecovery('show', state.profileId)}>
          {t('Показать код восстановления Paw')}
        </Button>}
      {recoveryError && <p className="text-error" role="alert">{t(recoveryError)}</p>}
      {state.status === 'ready' && page === 'profile' && <>
        <p>{t('Короткий ID профиля')} <code title={state.profileId}>
          {shortFriendsId(state.profileId)}</code></p>
        <details ref={fullProfileId}>
          <summary>{t('Показать полный ID профиля')}</summary>
          <label>{t('Полный ID профиля')}<input ref={profileInput} value={state.profileId} readOnly
            onFocus={event => event.currentTarget.select()}/></label>
        </details>
        {firstDevice && <FriendsFirstDeviceControl key={state.profileId} profileId={state.profileId}
          {...firstDevice} onClear={onPrivacyClear}/>}
        {deviceRoster && <FriendsDeviceRoster key={state.profileId} profileId={state.profileId} {...deviceRoster}/>}
        {pawLock && <PawLockSettings key={state.profileId} {...pawLock}/>}
        {linkDevice && <Button type="button" aria-haspopup="dialog" onClick={event => openDeviceLink(event.currentTarget)}>
          {t('Добавить устройство Paw')}
        </Button>}
        {copy && <Button type="button" aria-disabled={copyStatus.status === 'copying' || undefined}
          onClick={() => void copyProfile(state.profileId, 'id')}>
          {t('Скопировать ID профиля')}
        </Button>}
        {copyContactCard && <Button type="button" aria-disabled={copyStatus.status === 'copying' || undefined}
          onClick={() => void copyProfile(state.profileId, 'card')}>
          {t('Скопировать карточку контакта')}
        </Button>}
        {showContactCard && copyShownContactCard && <>
          <Button type="button" aria-haspopup="dialog" onClick={event => {
            ownCardTrigger.current = event.currentTarget;
            setShowingOwnCard(true);
          }}>{t('Моя карточка профиля')}</Button>
          {showingOwnCard && <FriendsOwnContactCard key={state.profileId} profileId={state.profileId}
            load={showContactCard} copy={copyShownContactCard} ownInvites={ownInvites} onClear={onPrivacyClear} onPrivacyDismiss={dismissOwnCard}
            onClose={() => { restoreOwnCardFocus.current = true; setShowingOwnCard(false); }}/>}
        </>}
        {copyStatus.status === 'copying' && copyStatus.target === 'card' &&
          <p role="status">{t('Копируем карточку контакта…')}</p>}
        {copyStatus.status === 'copied' && <p role="status">{t('Скопировано в буфер обмена.')}</p>}
        {copyStatus.status === 'error' && <p className="text-error" role="alert">
          {copyStatus.target === 'card' ? t('Не удалось скопировать карточку контакта. Попробуйте ещё раз.') :
            t('Не удалось скопировать. Выделите значение и нажмите Ctrl+C.')}
        </p>}
        {inspectContactCard && <>
          <Button type="button" onClick={event => {
            inspectButton.current = event.currentTarget;
            setInspectingContactCard(true);
          }}>
            {t('Проверить карточку контакта')}
          </Button>
          {inspectingContactCard && <FriendsContactCardVerifier inspect={inspectContactCard} relayChoices={relayChoices} firstContact={firstContact} onClear={onPrivacyClear} onClose={() => {
            restoreInspectFocus.current = true;
            setInspectingContactCard(false);
          }}/>}
        </>}
        {notifications && history && <>
          <Button type="button" className="friends-global-notifications" aria-haspopup="dialog"
            aria-disabled={conversationOperation !== 'idle' || undefined} onClick={event => {
              if (conversationOperation !== 'idle') return;
              notificationsTrigger.current = event.currentTarget;
              setNotificationsOpen(true);
            }}>{t('Личные уведомления')}</Button>
          {notificationsOpen && <FriendsNotificationDialog key={state.profileId} peerId={null}
            get={peerId => runConversationOperation(() => notifications.get(peerId))}
            set={(...args) => runConversationOperation(() => notifications.set(...args))}
            readReceipts={readReceipts && {
              get: peerId => runConversationOperation(() => readReceipts.get(peerId)),
              set: (peerId, mode) => runConversationOperation(() => readReceipts.set(peerId, mode)),
            }}
            onClear={history.onClear} onPrivacyDismiss={dismissNotifications} onClose={() => {
              restoreNotificationsFocus.current = true;
              setNotificationsOpen(false);
            }}/>}
        </>}
        {details && <FriendsProfileDetails key={state.profileId} profileId={state.profileId} {...details}/>}
      </>}
    </div>
    {linkingDevice && linkDevice && (state.status === 'missing' || state.status === 'recovered' ||
      (state.status === 'ready' && page === 'profile')) &&
      <FriendsDeviceLinkDialog profileId={state.status === 'ready' ? state.profileId : undefined}
        reauthorizing={state.status === 'recovered'} link={linkDevice}
        onClear={onPrivacyClear} onPrivacyDismiss={dismissDeviceLink} onClose={() => {
          restoreDeviceLinkFocus.current = true;
          setLinkingDevice(false);
        }} onLinked={profileId => {
          dismissDeviceLink();
          setState({ status: 'ready', profileId, focusId: true });
          onCreated();
        }}/>}
    {state.status === 'ready' && page === 'add-contact' && inspectContactCard &&
      <FriendsContactCardVerifier key={state.profileId} inspect={inspectContactCard} relayChoices={relayChoices} firstContact={firstContact} onClear={onPrivacyClear}/>}
    {state.status === 'ready' && page === 'relay-nodes' && relayNodes && onPrivacyClear &&
      <FriendsRelayNodes key={state.profileId} list={relayNodes} inspect={inspectContactCard} choices={relayChoices}
        probe={probeRelayNode} denylist={relayDenylist} copyReport={copyRelayReport} invitation={relayInvitation} candidates={relayCandidates}
        hostPin={communityHostPin}
        onClear={onPrivacyClear} onBack={onLeaveRelayNodes}/>}
    {state.status === 'ready' && page !== 'friends' && railSearchHost && history?.search &&
      <FriendsRailHistorySearch key={state.profileId + ':' + page} host={railSearchHost} search={history.search} onClear={history.onClear}/>}
    {state.status === 'ready' && waitForConversation && <p role="status">{t('Загружаем список…')}</p>}
    {state.status === 'ready' && !waitForConversation && directory && (page === 'requests' || page === 'friends' && !history) && <FriendsDirectory
      key={state.profileId + ':' + page} kind={page}
      list={page === 'friends' ? directory.contacts : directory.requests} onClear={directory.onClear}
      onChanged={page === 'friends' || directory.resolveRequest ? directory.onChanged : undefined}
      onResolve={page === 'requests' ? directory.resolveRequest : undefined}
      onCancelLocal={page === 'requests' ? directory.cancelLocalRequest : undefined}
      onAccepted={page === 'requests' && history?.open && onOpenFriends ? peerId => {
        setAcceptedPeer(peerId);
        onOpenFriends();
      } : undefined}/>}
    {state.status === 'ready' && !waitForConversation && page === 'blocked' && blocked &&
      <FriendsBlocked key={state.profileId} {...blocked}/>}
    {state.status === 'ready' && !waitForConversation && page === 'friends' && (history
      ? <FriendsConversations key={state.profileId} {...history} markRead={persistReadMark ? markRead : undefined}
        typing={typing ?? history.typing}
        acceptedPeer={acceptedPeer}
        notificationTarget={notificationTarget} onNotificationHandled={onNotificationHandled}
        openRelayNodes={relayNodes ? onOpenRelayNodes : undefined}
        setFavorite={persistFavorite ? setFavorite : undefined} setHidden={persistHidden ? setHidden : undefined}
        railSearchHost={railSearchHost}
        railDirectoryHost={railDirectoryHost}
        search={searchHistory ? search : undefined}
        runConversationOperation={runConversationOperation}
        contacts={directory && { list: directory.contacts, onClear: directory.onClear, onChanged: directory.onChanged }}/>
      : <p role="status">{t('Локальная история недоступна.')}</p>)}
  </section>;
}

const firstDeviceMessages = {
  ready: 'Устройство Friends подготовлено.',
  'roster-expired': 'Срок действия реестра устройств истёк.',
  'recovery-required': 'Для этого профиля требуется восстановление устройства.',
  'policy-required': 'Подготовка устройства Friends пока недоступна. Ваши серверы можно открыть из списка серверов.',
} as const;

function FriendsFirstDeviceControl({ profileId, preview, apply, onClear }: NonNullable<FriendsProfileAccess['firstDevice']> & {
  profileId: string;
  onClear?: FriendsProfileAccess['onPrivacyClear'];
}) {
  const [state, setState] = useState<FriendsFirstDeviceSetupPreview | { status: 'apply-error' }>();
  const [busy, setBusy] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const revision = useRef(0);
  const mounted = useRef(false);
  const pending = useRef(false);
  const foreground = () => !document.hidden && document.hasFocus();

  useLayoutEffect(() => {
    mounted.current = true;
    function clear() {
      revision.current++;
      pending.current = false;
      setState(undefined);
      setBusy(false);
    }
    function focus() { setAttempt(value => value + 1); }
    function visibility() { if (document.hidden) clear(); }
    const unsubscribe = onClear?.(clear);
    window.addEventListener('blur', clear);
    window.addEventListener('focus', focus);
    document.addEventListener('visibilitychange', visibility);
    return () => {
      mounted.current = false;
      revision.current++;
      unsubscribe?.();
      window.removeEventListener('blur', clear);
      window.removeEventListener('focus', focus);
      document.removeEventListener('visibilitychange', visibility);
    };
  }, [onClear]);

  useEffect(() => {
    if (!foreground() || pending.current) return;
    const current = ++revision.current;
    void preview(profileId).then(result => {
      if (revision.current !== current || !foreground()) return;
      setState(result.status === 'setup-required' ? { status: result.status, token: result.token } : { status: result.status });
    }, () => {
      if (revision.current === current && foreground()) setState({ status: 'unavailable' });
    });
    return () => { if (revision.current === current) revision.current++; };
  }, [attempt, preview, profileId]);

  async function prepareDevice() {
    if (state?.status !== 'setup-required' || pending.current || !foreground()) return;
    const current = ++revision.current;
    const isCurrent = () => revision.current === current && foreground();
    pending.current = true;
    setBusy(true);
    try {
      const { status } = await apply(state.token);
      if (!isCurrent()) {
        // Refocus can precede settlement of the native modal. Read a fresh
        // status once setup finishes, without displaying the retired reply.
        if (mounted.current && foreground()) setAttempt(value => value + 1);
        return;
      }
      if (status === 'cancelled') {
        setState(undefined);
        setAttempt(value => value + 1);
      } else if (status === 'ready' || status === 'roster-expired' || status === 'recovery-required' ||
          status === 'policy-required' || status === 'locked') {
        setState({ status });
      } else {
        setState({ status: 'apply-error' });
      }
    } catch {
      if (isCurrent()) setState({ status: 'apply-error' });
    } finally {
      if (isCurrent()) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  if (state?.status === 'setup-required') return <Button type="button" disabled={busy}
    onClick={() => void prepareDevice()}>{t(busy ? 'Подготавливаем устройство…' : 'Подготовить это устройство')}</Button>;
  if (state?.status === 'ready' || state?.status === 'roster-expired' || state?.status === 'recovery-required' ||
      state?.status === 'policy-required') {
    return <p role="status">{t(firstDeviceMessages[state.status])}</p>;
  }
  if (state?.status === 'unavailable') return <>
    <p role="status">{t('Не удалось проверить готовность устройства Friends.')}</p>
    <Button type="button" onClick={() => {
      setState(undefined);
      setAttempt(value => value + 1);
    }}>{t('Повторить')}</Button>
  </>;
  if (state?.status === 'apply-error') return <p role="alert" className="text-error">{t('Не удалось подготовить устройство Friends.')}</p>;
  return null;
}

function FriendsBlocked({ list, onClear, get, change }: NonNullable<FriendsProfileAccess['blocked']>) {
  const [revision, setRevision] = useState(0);
  const [peer, setPeer] = useState<string | null>(null);
  const region = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const restoreFocus = useRef<'trigger' | 'region' | null>(null);

  useEffect(() => {
    if (peer) return;
    if (restoreFocus.current === 'trigger') trigger.current?.focus();
    if (restoreFocus.current === 'region') region.current?.focus();
    restoreFocus.current = null;
    trigger.current = null;
  }, [peer]);

  return <div ref={region} tabIndex={-1} role="group" aria-label={t('Заблокированные')}>
    <FriendsDirectory key={revision} kind="blocked" list={list} onClear={onClear} onUnblock={(peerId, button) => {
      if (document.hidden || !document.hasFocus()) return;
      trigger.current = button;
      setPeer(peerId);
    }}/>
    {peer && <FriendsRelationshipDialog peerId={peer} action="unblock" get={get} change={change} onClear={onClear}
      onDismiss={restore => {
        restoreFocus.current = restore ? 'trigger' : null;
        setPeer(null);
      }}
      onSuccess={() => {
        // The successful action removes its trigger from the refreshed list.
        restoreFocus.current = 'region';
        setPeer(null);
        setRevision(value => value + 1);
      }}/>}
  </div>;
}
