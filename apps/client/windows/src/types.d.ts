interface UpdateState { status: 'idle' | 'checking' | 'check-failed' | 'available' | 'downloading' | 'installing' | 'failed' | 'security-failed'; version?: string; prerelease?: boolean; progress?: number; installable?: boolean; source?: string; }
// Chromium supports AudioContext.setSinkId; TypeScript's DOM declarations lag it.
interface AudioContext { setSinkId(sinkId: string): Promise<void>; }
interface HostStatus { running: boolean; serverId?: string; apiProtocolVersion?: 2 | 3; e2ee?: boolean; name?: string; port?: number; mapped?: boolean; internet?: boolean; localAddress?: string; invitations?: string[]; message?: string; relayStorage?: 'volatile' | 'unavailable'; }
interface PublicFriendsIdentity { profileId: string; recoveryRequired?: true; }
type FriendsIdentityRecoveryRequest = ['show', string] | ['restore'];
type FriendsIdentityRecoveryResult = { status: 'recovered'; profileId: string }
  | { status: 'shown' | 'invalid-code' | 'cancelled' | 'locked' | 'unavailable' };
interface FriendsLocalProfileDetails {
  nickname: string;
  avatar: string | null;
  bio: string;
  customStatus: string;
  presence: 'available' | 'away' | 'dnd' | 'invisible';
  shareLastActivity: boolean;
  showSharedCommunity: boolean;
}
type FriendsPresencePolicyProjection = { status: 'pending-confirmation' | 'confirmed' | 'unavailable' };
type FriendsProfileDetailsResult = { status: 'ready'; details: FriendsLocalProfileDetails; presencePolicy?: FriendsPresencePolicyProjection }
  | { status: 'locked' | 'invalid' | 'unavailable' };
type FriendsPeerProfileDetails = Pick<FriendsLocalProfileDetails, 'nickname' | 'avatar' | 'bio' | 'customStatus'>;
type FriendsVisiblePresence = { mode: 'available' | 'away' | 'dnd'; expiresAtMs: number; lastActivityAtMs?: number };
type FriendsPeerProfileResult = { status: 'ready'; details?: FriendsPeerProfileDetails; presence?: FriendsVisiblePresence }
  | { status: 'locked' | 'unavailable' };
type FriendsPeerProfileShareResult = { status: 'queued' | 'submitted' | 'locked' | 'unavailable' };
type FriendsFirstDeviceSetupStatus = 'ready' | 'roster-expired' | 'recovery-required' | 'policy-required' | 'locked' | 'unavailable';
type FriendsFirstDeviceSetupPreview = { status: 'setup-required'; token: string } | { status: FriendsFirstDeviceSetupStatus };
type FriendsFirstDeviceSetupResult = { status: FriendsFirstDeviceSetupStatus | 'cancelled' };
type FriendsDeviceRosterResult = { status: 'ready'; expiresAtMs: number; rosterHead: string; canRevoke: boolean; canRenew?: boolean;
  transfer?: { canIssue: boolean; canAccept: boolean; fenced: boolean; retryTargetDeviceId: string | null };
  devices: Array<{ deviceId: string; current: boolean; name?: string | null; activity?: 'foreground-local' | 'unknown' }> }
  | { status: 'roster-expired' | 'locked' | 'unavailable' };
type FriendsDeviceRevocationResult = { status: 'revoked' | 'cancelled' | 'locked' | 'unavailable' };
type FriendsDeviceRenameResult = { status: 'saved' | 'invalid' | 'locked' | 'unavailable' };
type FriendsRosterPublicationResult = { status: 'checked'; accepted: number; pending: number; quarantined: number }
  | { status: 'locked' | 'unavailable' };
type FriendsRosterRefreshResult = { status: 'updated' | 'unchanged' | 'locked' | 'unavailable' };
type FriendsRosterRenewResult = { status: 'renewed' | 'renewed-pending'; rosterHead: string }
  | { status: 'locked' | 'unavailable' };
type FriendsRosterTransferIssueResult = { status: 'issued'; code: string; fingerprint: string; expiresAtMs: number }
  | { status: 'cancelled' | 'locked' | 'unavailable' };
type FriendsRosterTransferAcceptResult = { status: 'accepted' | 'cancelled' | 'locked' | 'unavailable' };
type FriendsDeviceLinkRequest = ['issue' | 'respond' | 'adopt', string] | ['approve', string, string, string] | ['cancel'];
type FriendsDeviceLinkResult = { status: 'invitation' | 'approved'; code: string; expiresAtMs: number }
  | { status: 'response'; code: string; fingerprint: string; expiresAtMs: number }
  | { status: 'linked'; profileId: string } | { status: 'cancelled' | 'unavailable' | 'locked' };
type FriendsContactCardPreview = { status: 'verified-card'; profileId: string; canQueueFirstContact?: true }
  | { status: 'invalid-card' | 'card-expired' };
type FriendsRelayChoice = { token: string; route: { origin: string; relayId: string; generationId: string; tlsFingerprint: string } };
type FriendsOwnDeviceRelayPage = { status: 'ready'; choices: Array<FriendsRelayChoice & { selected: boolean }>;
  clearToken: string | null; nextCursor: string | null; selected: FriendsRelayChoice['route'] | null;
  canReviewContentTransport?: boolean;
  phase: 'off' | 'awaiting-permission' | 'establishing' | 'ready' | 'unavailable' } | { status: 'locked' | 'unavailable' };
type FriendsOwnDeviceRelayResult = { status: 'selected' | 'cleared' | 'cancelled' | 'locked' | 'unavailable' };
type FriendsOwnDeviceTransportVoteResult = { status: 'signed'; code: string } |
  { status: 'cancelled' | 'locked' | 'unavailable' };
type FriendsOwnDeviceContentVoteResult = { status: 'signed'; code: string; approvalDigest: string } |
  { status: 'cancelled' | 'locked' | 'unavailable' };
type FriendsOwnPreviewConsentResult = { status: 'ready'; approvalDigest: string } |
  { status: 'locked' | 'unavailable' };
type FriendsOwnPreviewTransferResult = { status: 'queued' | 'cancelled' | 'locked' | 'unavailable' };
type FriendsOwnInviteRoutes = { status: 'ready'; routes: FriendsRelayChoice[]; nextCursor: string | null } |
  { status: 'unavailable' };
type FriendsOwnInviteList = { status: 'ready'; invites: { token: string; createdAtMs: number; expiresAtMs: number | null }[];
  nextCursor: string | null } | { status: 'unavailable' };
type FriendsOwnInviteIssue = { status: 'issued'; friendCode: string; cardText: string; expiresAtMs: number } |
  { status: 'indeterminate' | 'unavailable' };
type FriendsRelayChoicePreview = { status: 'ready'; peerProfileId: string; choices: FriendsRelayChoice[] }
  | { status: 'none' | 'unavailable' | 'invalid-card' | 'card-expired' };
type FriendsRelayChoiceResult = { status: 'selected' | 'revoked' | 'unchanged' | 'cancelled' | 'unavailable' };
type FriendsRelaySelectionRow = { peerProfileId: string; alias?: string; blocked?: true; route: FriendsRelayChoice['route'] };
type FriendsRelayAdmissionInvitationPreview = { status: 'ready'; token: string;
  route: { origin: string; relayId: string; generationId: string; tlsFingerprint: string }; expiresAtMs: number } | { status: 'unavailable' };
type FriendsRelayAdmissionInvitationOutcome = 'admitted' | 'already-admitted' | 'roster-pending' | 'cancelled' | 'unavailable';

type FriendsRelaySelectionPage = { status: 'ready'; items: FriendsRelaySelectionRow[]; nextCursor: string | null } | { status: 'unavailable' };
type FriendsRelayCandidate = { route: FriendsRelayChoice['route']; revision: number; expiresAtMs: number;
  status: 'pending-admission' | 'pending-compatibility' | 'ready-to-confirm' | 'awaiting-peer-confirmation' | 'confirmed-standby';
  canConfirm?: true; confirmationToken?: string };
type FriendsRelayCandidateError = { status: 'locked' | 'unavailable' | 'invalid-request' };
type FriendsRelayOffer = { token: string; label: string; device: string };
type FriendsRelayCandidateList = { status: 'ready'; items: (FriendsRelayCandidate & { token?: string })[];
  offers?: FriendsRelayOffer[] } | FriendsRelayCandidateError;
type FriendsRelayCandidateCheck = { status: 'ready'; candidate: FriendsRelayCandidate } | FriendsRelayCandidateError;
type FriendsRelayEnrollmentPreview = ({ status: 'ready' } & FriendsRelayChoice) | { status: 'none' | 'unavailable' };
type FriendsRelayEnrollmentResult = { status: 'admitted' | 'roster-pending' | 'already-admitted' | 'cancelled' | 'unavailable' };
type FriendsReplyTarget = { messageId: string; direction: 'incoming' | 'outgoing' };
type FriendsReplyPreview = FriendsReplyTarget & ({ status: 'available'; preview: string; attachment?: true } | { status: 'unavailable' });
type FriendsAttachment = { name: string; bytes: number; mediaType: string; kind: 'file' | 'image' | 'video' | 'voice' };
type FriendsAttachmentSaveResult = { status: 'saved' | 'cancelled' | 'none' | 'locked' | 'unavailable' };
type FriendsVoiceMediaType = 'audio/webm' | 'audio/ogg';
type FriendsVideoMediaType = 'video/mp4' | 'video/webm';
type FriendsAttachmentPreviewResult = {
  status: 'ready'; mediaType: 'image/png' | 'image/jpeg' | 'image/webp'; bytes: ArrayBuffer;
} | {
  status: 'ready'; kind: 'voice'; mediaType: FriendsVoiceMediaType; bytes: ArrayBuffer;
} | {
  status: 'ready'; kind: 'video'; mediaType: FriendsVideoMediaType; bytes: ArrayBuffer;
} | {
  status: 'ready'; kind: 'gif'; mediaType: 'image/gif'; bytes: ArrayBuffer;
} | { status: 'none' | 'unavailable' | 'locked' };
type FriendsAttachmentQueueResult = { status: 'queued' | 'cancelled' | 'none' | 'locked' | 'unavailable' };
type FriendsAttachmentRetryResult = { status: 'queued' | 'none' | 'locked' | 'unavailable' };
type FriendsAttachmentDownloadResult = { status: 'queued' | 'expired' | 'none' | 'locked' | 'unavailable' } |
  { status: 'recovering'; expiresAtMs: number };
type FriendsHistoryContent = {
  text: string;
  edited?: true;
  attachment?: FriendsAttachment;
  attachmentGroup?: { groupId: string; index: number; count: number; caption?: string };
  attachmentDownload?: 'remote' | 'queued' | 'expired' | 'recovering';
  attachmentThumbnailAvailable?: true;
  attachmentPreviewOnly?: true;
  attachmentExpiresAtMs?: number;
  attachmentRequestExpiresAtMs?: number;
  attachmentRecoveryAvailable?: boolean;
  interactive?: import('./FriendsInteractiveCard').FriendsInteractiveSnapshot;
};
type FriendsGalleryDelivery = 'pending' | 'waiting' | 'audience-changed';
type FriendsOutgoingMessage = {
  messageId: string;
  sequence: null;
  direction: 'outgoing';
  sentAtMs: number;
  deliveryStatus: 'queued' | 'authorization-required' | 'relay-accepted' | 'device-delivered' | 'read' | 'expired' | 'delivery-uncertain';
  galleryDelivery?: FriendsGalleryDelivery;
  relayStorage?: 'volatile' | 'persistent';
  waitingForDevices?: true;
  sending?: true;
  relayWasAccepted?: true;
  canRetryText?: true;
  canRestoreDraft?: true;
  canMutateText?: true;
  canBookmark?: true;
  bookmarked?: true;
  replyTo?: FriendsReplyPreview;
} & FriendsHistoryContent;
type FriendsArchivedOutgoingMessage = Omit<FriendsOutgoingMessage, 'deliveryStatus' | 'galleryDelivery' | 'relayStorage' | 'canRetryText' |
  'canRestoreDraft' | 'canMutateText' | 'waitingForDevices' | 'relayWasAccepted' | 'sending'> & {
  deliveryStatus?: never; galleryDelivery?: never; relayStorage?: never; canRetryText?: never; canRestoreDraft?: never; canMutateText?: never;
  waitingForDevices?: never; relayWasAccepted?: never; sending?: never;
};
type FriendsHistoryPage = {
  status: 'ready';
  items: (({ messageId: string; sequence: number | null; bookmarked?: true; direction?: never;
    replyTo?: FriendsReplyPreview } & FriendsHistoryContent)
    | FriendsOutgoingMessage | FriendsArchivedOutgoingMessage)[];
  nextCursor: string | null;
  outgoingHistory?: true;
} | { status: 'invalid-request' | 'unavailable' | 'busy' | 'locked' | 'identity-required' | 'storage-uninitialized' };
type FriendsHistorySearchPage = {
  status: 'ready';
  items: ({ peerId: string; messageId: string; sequence: number | null; text: string } &
    ({ direction?: never; receivedAtMs?: number } | { direction: 'outgoing'; sentAtMs: number }))[];
  nextCursor: string | null;
} | Exclude<FriendsHistoryPage, { status: 'ready' }>;
type FriendsHistoryRemoveResult = { status: 'removed' | 'none' } | Exclude<FriendsHistoryPage, { status: 'ready' }>;
type FriendsHistoryClearResult = { status: 'cleared' } | Exclude<FriendsHistoryPage, { status: 'ready' }>;
type FriendsRelationshipAction = 'remove' | 'block' | 'unblock';
type FriendsRelationshipUnavailable = { status: 'none' } | Exclude<FriendsHistoryPage, { status: 'ready' }>;
type FriendsRelationshipResult = { status: 'ready'; relationship: 'friends' | 'blocked'; token: string } | FriendsRelationshipUnavailable;
type FriendsRelationshipChangeResult = { status: 'updated' } | FriendsRelationshipUnavailable;
type FriendsMessageBookmarkResult = { status: 'updated'; bookmarked: boolean }
  | { status: 'none' } | Exclude<FriendsHistoryPage, { status: 'ready' }>;
type FriendsNotificationMode = 'all' | 'silent' | 'off';
type FriendsNotificationPreview = 'generic' | 'name' | 'full';
type FriendsNotificationMute = 'keep' | 'clear' | 'hour' | 'day';
type FriendsNotificationPreferences = {
  mode: FriendsNotificationMode | 'inherit';
  preview: FriendsNotificationPreview | 'inherit';
  muteUntilMs: number | null;
};
type FriendsEffectiveNotificationPreferences = {
  mode: FriendsNotificationMode;
  preview: FriendsNotificationPreview;
  muteUntilMs: number | null;
};
type FriendsNotificationPreferencesResult<Status extends 'ready' | 'updated'> = {
  status: Status;
  preferences: FriendsNotificationPreferences;
  effective?: FriendsEffectiveNotificationPreferences;
} | Exclude<FriendsHistoryPage, { status: 'ready' }> | (Status extends 'updated' ? { status: 'none' } : never);
type FriendsReadReceiptMode = 'on' | 'off' | 'inherit';
type FriendsReadReceiptPreferencesResult<Status extends 'ready' | 'updated'> = {
  status: Status;
  mode: FriendsReadReceiptMode;
  effective: boolean;
} | { status: 'locked' | 'unavailable' };
type FriendsHistorySearchFilters = { fromMs: number | null; toMs: number | null; linksOnly: boolean; attachmentKind?: 'image' | 'video' | 'file' } &
  ({ incomingOnly?: true; senderId?: never } | { senderId: string; incomingOnly?: never });
type FriendsOpenConversationPage = (Extract<FriendsHistoryPage, { status: 'ready' }> & {
  peerId: string;
  outgoingHistory?: true;
  alias?: string;
  favorite?: true;
  hidden?: true;
  unreadFrom?: number;
  readToken?: string;
  draft?: string;
  draftToken?: string;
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
  deliveryToken?: string;
  updateCursor?: string;
})
  | Exclude<FriendsHistoryPage, { status: 'ready' }> | { status: 'none' };
type FriendsConversationReadResult = { status: 'marked' } | Exclude<FriendsHistoryPage, { status: 'ready' }> | { status: 'none' };
type FriendsContactAliasResult = { status: 'updated'; alias: string | null }
  | Exclude<FriendsHistoryPage, { status: 'ready' }> | { status: 'none' };
type FriendsContactIdentityConfirmationResult = { status: 'updated'; identityConfirmed: boolean }
  | Exclude<FriendsHistoryPage, { status: 'ready' }> | { status: 'none' | 'mismatch' };
type FriendsContactFavoriteResult = { status: 'updated'; favorite: boolean }
  | Exclude<FriendsHistoryPage, { status: 'ready' }> | { status: 'none' };
type FriendsContactHiddenResult = { status: 'updated'; hidden: boolean }
  | Exclude<FriendsHistoryPage, { status: 'ready' }> | { status: 'none' };
type FriendsDraftSaveResult = { status: 'saved' | 'superseded' | 'none' }
  | Exclude<FriendsHistoryPage, { status: 'ready' }>;
type FriendsConversationSendResult = { status: 'queued' | 'queued-relay-incompatible' | 'recovered'; messageId: string; sendToken: string; item?: FriendsOutgoingMessage }
  | { status: 'retry-ready'; sendToken: string }
  | { status: 'none' | 'temporary-devices-unavailable' | 'signal-recovery-required' } | Exclude<FriendsHistoryPage, { status: 'ready' }>;
type FriendsAlternateDevice = { token: string; label: string };
type FriendsAlternateDevicesResult = { status: 'ready'; devices: FriendsAlternateDevice[] } | { status: 'unavailable' | 'locked' };
type FriendsAlternateDeviceRequestResult = { status: 'requested' | 'unavailable' | 'locked' };
type FriendsAlternateInvitation = FriendsAlternateDevice & { authorized?: true };
type FriendsAlternateInvitationsResult = { status: 'ready'; items: FriendsAlternateInvitation[] } | { status: 'unavailable' | 'locked' };
type FriendsAlternateInvitationAcceptResult = { status: 'accepted' | 'unavailable' | 'locked' };
type FriendsAlternateSendTarget = { status: 'ready'; token: string; label: string };
type FriendsAlternateSendTargetResult = FriendsAlternateSendTarget | { status: 'unavailable' | 'locked' };
type FriendsRelayDiagnostics = {
  status: 'ready';
  currentRoute: string | null;
  backupRoute: string | null;
  availability: 'not-configured' | 'unverified' | 'reachable' | 'unavailable';
  roundTripMs: number | null;
  pendingTexts: number;
  preparedPackets: number;
  newTextReadiness?: {
    primary: 'verified' | 'unverified';
    standby: 'locally-authorized' | 'unconfirmed';
    pairMatch: 'same-device' | 'different-device' | 'unconfirmed';
    existing: 'clear' | 'prepared' | 'ambiguous';
  };
  issue?: 'consent-missing' | 'route-inactive' | 'relay-denied' | 'relay-unavailable';
};
type FriendsRelayDiagnosticsResult = FriendsRelayDiagnostics | { status: 'unavailable' | 'locked' };
type FriendsRelaySelectionProbeResult = (Pick<FriendsRelayDiagnostics, 'status' | 'roundTripMs' | 'issue'> & {
  availability: Exclude<FriendsRelayDiagnostics['availability'], 'not-configured'>;
}) | { status: 'unavailable' | 'locked' };
type FriendsConversationUpdatesResult = {
  status: 'ready';
  items: Extract<FriendsHistoryPage, { status: 'ready' }>['items'];
  changedItems?: Extract<FriendsHistoryPage, { status: 'ready' }>['items'];
  removedTextMessages?: { direction: 'incoming' | 'outgoing'; messageId: string }[];
  updateCursor: string;
  hasMore: boolean;
  readToken?: string;
  unreadFrom?: number;
} | { status: 'none' } | Exclude<FriendsHistoryPage, { status: 'ready' }>;
type FriendsConversationDeliveryResult = { status: 'ready'; retryRoutesReady?: boolean; items: Pick<FriendsOutgoingMessage,
  'messageId' | 'deliveryStatus' | 'galleryDelivery' | 'relayStorage' | 'canRetryText' | 'canRestoreDraft' | 'waitingForDevices' | 'relayWasAccepted' | 'sending'>[] }
  | { status: 'none' } | Exclude<FriendsHistoryPage, { status: 'ready' }>;
type FriendsConversationPage = { status: 'ready'; peers: string[]; nextCursor: string | null; outgoingHistory?: true }
  | Exclude<FriendsHistoryPage, { status: 'ready' }>;
type FriendsGalleryAudience = { peerId: string; token: string };
type FriendsGalleryDraftReference = FriendsGalleryAudience & { draftToken: string };
type FriendsGalleryError = { status: 'unavailable' | 'locked' | 'busy' };
type FriendsGallerySelection = { status: 'selected'; draftToken: string; single?: true;
  attachments: { attachmentId: string; name: string; bytes: number; mediaType: string }[] };
type FriendsDirectoryRow = { peerId: string; alias?: string; unread?: number; favorite?: true; hidden?: true; onlineUntilMs?: number;
  preview?: { text: string; atMs?: number; deliveryStatus?: FriendsOutgoingMessage['deliveryStatus']; waitingForDevices?: true } }
  | { peerId: string; direction: 'incoming' | 'outgoing'; expiresAtMs: number; actionToken?: string;
    pendingLocal?: true; cancelToken?: string };
type FriendsRequestResolution = { status: 'queued' | 'none' } | Exclude<FriendsHistoryPage, { status: 'ready' }>;
type FriendsLocalRequestCancellation = { status: 'cancelled' | 'already-prepared' | 'none' } |
  Exclude<FriendsHistoryPage, { status: 'ready' }>;
type FriendsDirectoryPage = { status: 'ready'; rows: FriendsDirectoryRow[]; nextCursor: string | null }
  | Exclude<FriendsHistoryPage, { status: 'ready' }>;
type FriendsStorageInitialization = { status: 'initialized' } | Exclude<FriendsHistoryPage, { status: 'ready' }>;
type FriendsBadgeCounts = { unreadMessages: number; incomingRequests: number };
type FriendsSystemAccess = 'available' | 'locked' | 'paw-locked' | 'paw-recovery' | 'unavailable';
type PawLockFailure = 'cancelled' | 'unavailable' | 'stale' | 'focus-required' | 'error' |
  'device-missing' | 'not-configured' | 'policy-denied' | 'busy' | 'retries-exhausted';
interface HostCheckResult {
  state: 'internet' | 'unconfirmed' | 'error' | 'cancelled'; tcp: [boolean, boolean]; udp: boolean;
  reason?: 'no-interface' | 'no-public-ip' | 'ports-in-use' | 'check-failed' | 'checker-unavailable';
  network?: { lanIP: string; wanIP: string; externalIP: string; probeIP: string; comparison: 'same' | 'additional-nat' | 'different' | 'unavailable' };
}
interface Window {
  desktop?: {
    friendsTypingAvailable?: boolean;
    openFriendsTypingWindow?(scope: { peerId: string; token: string }): Promise<string | null>;
    requestFriendsTypingWindow?(sessionId: string, nonempty: boolean): Promise<boolean>;
    publishFriendsTypingWindow?(sessionId: string): Promise<boolean>;
    closeFriendsTypingWindow?(sessionId: string): Promise<boolean>;
    onFriendsTypingWindowEvent?(callback: (event: { sessionId: string;
      type: 'connected' | 'typing' | 'closed'; expiresAtMs?: number }) => void): () => void;
    membership?(action:string,input?:Record<string,unknown>):Promise<{value?:unknown;error?:{code:string;recoveryProfiles?:string[];retryAfter?:number}}>;
    getFriendsIdentity?(): Promise<PublicFriendsIdentity | null>;
    friendsIdentityRecovery?(...request: FriendsIdentityRecoveryRequest): Promise<FriendsIdentityRecoveryResult>;
    copyFriendsProfileId?(profileId: string): Promise<void>;
    getFriendsProfileDetails?(profileId: string): Promise<FriendsProfileDetailsResult>;
    getFriendsPeerProfile?(peerId: string): Promise<FriendsPeerProfileResult>;
    shareFriendsProfile?(peerId: string): Promise<FriendsPeerProfileShareResult>;
    getFriendsProfilePublication?(peerId: string): Promise<FriendsPeerProfileShareResult>;
    setFriendsProfileDetails?(profileId: string, details: FriendsLocalProfileDetails): Promise<FriendsProfileDetailsResult>;
    copyFriendsMessageText?(text: string): Promise<void>;
    saveFriendsAttachment?(input: { peerId: string; messageId: string }): Promise<FriendsAttachmentSaveResult>;
    previewFriendsAttachment?(input: { peerId: string; messageId: string; direction?: 'outgoing'; thumbnail?: true }): Promise<FriendsAttachmentPreviewResult>;
    requestFriendsAttachmentDownload?(input: { peerId: string; messageId: string; recover?: true }): Promise<FriendsAttachmentDownloadResult>;
    queueFriendsAttachment?(input: { peerId: string; token: string }): Promise<FriendsAttachmentQueueResult>;
    getFriendsGalleryDraft?(input: FriendsGalleryAudience): Promise<FriendsGallerySelection | FriendsGalleryError | { status: 'none' }>;
    selectFriendsGallery?(input: FriendsGalleryAudience & { draftToken?: string }): Promise<FriendsGallerySelection | FriendsGalleryError | { status: 'cancelled' }>;
    pasteFriendsGallery?(input: FriendsGalleryAudience & { draftToken?: string; files: { name: string; bytes: Uint8Array }[] }): Promise<FriendsGallerySelection | FriendsGalleryError>;
    removeFriendsGalleryAttachment?(input: FriendsGalleryDraftReference & { attachmentId: string }): Promise<FriendsGallerySelection | FriendsGalleryError | { status: 'cancelled' }>;
    cancelFriendsGallery?(input: FriendsGalleryDraftReference): Promise<FriendsGalleryError | { status: 'cancelled' }>;
    sendFriendsGallery?(input: FriendsGalleryDraftReference & { caption: string }): Promise<FriendsGalleryError | { status: 'queued' }>;
    closeFriendsGalleryAudience?(input: FriendsGalleryAudience & {discard?: true}): Promise<FriendsGalleryError | { status: 'cancelled' }>;
    queueFriendsVoice?(input: { peerId: string; token: string; mediaType: FriendsVoiceMediaType; bytes: Uint8Array }): Promise<FriendsAttachmentQueueResult>;
    actOnFriendsInteractiveMessage?(input: { peerId: string; token: string; messageId: string; direction: 'incoming' | 'outgoing';
      action: import('./FriendsInteractiveCard').FriendsInteractiveAction }): Promise<{ status: 'queued' } | Exclude<FriendsHistoryPage, { status: 'ready' }>>;
    createFriendsInteractiveMessage?(input: { peerId: string; token: string; operationId: string;
      creation: import('./FriendsInteractiveCard').FriendsInteractiveCreation }): Promise<{ status: 'queued' } | Exclude<FriendsHistoryPage, { status: 'ready' }>>;
    retryFriendsAttachment?(input: { peerId: string; messageId: string; token: string }): Promise<FriendsAttachmentRetryResult>;
    getFriendsRelationship?(peerId: string): Promise<FriendsRelationshipResult>;
    changeFriendsRelationship?(peerId: string, action: FriendsRelationshipAction, token: string): Promise<FriendsRelationshipChangeResult>;
    listFriendsBlocked?(cursor?: string | null, hiddenOnly?: true, query?: string): Promise<FriendsDirectoryPage>;
    createFriendsIdentity?(): Promise<PublicFriendsIdentity>;
    friendsFirstDeviceSetupPreview?(profileId: string): Promise<FriendsFirstDeviceSetupPreview>;
    listFriendsOwnDevices?(profileId: string): Promise<FriendsDeviceRosterResult>;
    friendsPresenceAssignmentAvailable?(profileId: string): Promise<boolean>;
    assignFriendsPresencePublisher?(profileId: string, targetDeviceId: string, rosterHead: string): Promise<
      {status:'assigned'; startsAtMs:number; expiresAtMs:number} | {status:'unavailable' | 'locked' | 'cancelled'}>;
    friendsOwnPresenceReviewAvailable?(profileId: string): Promise<boolean>;
    previewFriendsOwnPresenceRequest?(profileId: string, requesterId: string, rosterHead: string): Promise<
      {status: 'ready'; token: string; expiresAtMs: number; mode: 'available' | 'away' | 'dnd' | 'invisible'; shareLastActivity: boolean} |
      {status: 'unavailable' | 'locked'}>;
    confirmFriendsOwnPresenceRequest?(token: string): Promise<{status: 'confirmed' | 'unavailable' | 'locked'}>;
    cancelFriendsOwnPresenceRequest?(token: string): Promise<void>;
    listFriendsOwnDeviceRelays?(profileId: string, peerDeviceId: string, rosterHead: string, cursor: string | null): Promise<FriendsOwnDeviceRelayPage>;
    applyFriendsOwnDeviceRelay?(token: string): Promise<FriendsOwnDeviceRelayResult>;
    signPersistentOwnDeviceTransportVote?(profileId: string, peerDeviceId: string, rosterHead: string,
      reviewText: string): Promise<FriendsOwnDeviceTransportVoteResult>;
    signPersistentOwnDeviceContentVote?(profileId: string, peerDeviceId: string, rosterHead: string,
      peerId: string, category: string, reviewText: string | null): Promise<FriendsOwnDeviceContentVoteResult>;
    checkPersistentOwnPreviewConsent?(profileId: string, peerDeviceId: string, rosterHead: string,
      peerId: string): Promise<FriendsOwnPreviewConsentResult>;
    queuePersistentOwnPreviewTransfer?(profileId: string, peerDeviceId: string, rosterHead: string,
      peerId: string, approvalDigest: string, role: 'sender' | 'recipient', messageId: string | null): Promise<FriendsOwnPreviewTransferResult>;
    checkPersistentOwnTextConsent?(profileId: string, peerDeviceId: string, rosterHead: string,
      peerId: string): Promise<FriendsOwnPreviewConsentResult>;
    queuePersistentOwnTextTransfer?(profileId: string, peerDeviceId: string, rosterHead: string,
      peerId: string, approvalDigest: string, role: 'sender' | 'recipient'): Promise<FriendsOwnPreviewTransferResult>;
    renameFriendsOwnDevice?(profileId: string, deviceId: string, rosterHead: string, name: string): Promise<FriendsDeviceRenameResult>;
    revokeFriendsOwnDevice?(profileId: string, deviceId: string, rosterHead: string): Promise<FriendsDeviceRevocationResult>;
    publishFriendsOwnRoster?(profileId: string, rosterHead: string): Promise<FriendsRosterPublicationResult>;
    refreshFriendsOwnRoster?(profileId: string): Promise<FriendsRosterRefreshResult>;
    renewFriendsOwnRoster?(profileId: string, rosterHead: string): Promise<FriendsRosterRenewResult>;
    issueFriendsRosterTransfer?(profileId: string, deviceId: string, rosterHead: string): Promise<FriendsRosterTransferIssueResult>;
    acceptFriendsRosterTransfer?(profileId: string, code: string): Promise<FriendsRosterTransferAcceptResult>;
    linkFriendsDevice?(...args: FriendsDeviceLinkRequest): Promise<FriendsDeviceLinkResult>;
    friendsFirstDeviceSetupApply?(token: string): Promise<FriendsFirstDeviceSetupResult>;
    copyFriendsContactCard?(profileId: string): Promise<void>;
    showFriendsContactCard?(profileId: string): Promise<{ text: string; expiresAtMs: number; inviteCodesAvailable?: true }>;
    listFriendsOwnInviteRoutes?(profileId: string, cursor: string | null): Promise<FriendsOwnInviteRoutes>;
    listFriendsOwnInvites?(routeToken: string, cursor: string | null): Promise<FriendsOwnInviteList>;
    issueFriendsOwnInvite?(routeToken: string): Promise<FriendsOwnInviteIssue>;
    revokeFriendsOwnInvite?(token: string): Promise<{ status: 'revoked' | 'indeterminate' | 'unavailable' }>;
    copyShownFriendsContactCard?(profileId: string, text: string): Promise<void>;
    inspectFriendsContactCard?(text: string): Promise<FriendsContactCardPreview>;
    previewFriendsFirstContact?(text: string, friendCode: string): Promise<
      { status: 'ready'; peerProfileId: string; route: FriendsRelayChoice['route']; token: string } |
      { status: 'unavailable' | 'selection-required' | 'invalid-card' | 'card-expired' | 'invalid-code' | 'none' }>;
    previewTemporaryFriendsFirstContact?(serverId: string, text: string, friendCode: string): Promise<
      { status: 'ready'; peerProfileId: string; serverId: string; token: string } |
      { status: 'unavailable' | 'selection-required' | 'invalid-card' | 'card-expired' | 'invalid-code' | 'none' }>;
    queueFriendsFirstContact?(token: string): Promise<{ status: 'queued' | 'cancelled' | 'locked' | 'unavailable' | 'expired' }>;
    issueTemporaryFriendsInvite?(serverId: string): Promise<
      { status: 'issued'; cardText: string; friendCode: string; expiresAtMs: number; codeId: string } |
      { status: 'cancelled' | 'locked' | 'unavailable' | 'indeterminate' }>;
    listTemporaryFriendsInvites?(serverId: string, cursor?: string | null): Promise<
      { status: 'ready'; codes: { codeId: string; createdAtMs: number; expiresAtMs: number }[]; nextCursor: string | null } |
      { status: 'unavailable' }>;
    revokeTemporaryFriendsInvite?(serverId: string, codeId: string): Promise<
      { status: 'revoked' | 'cancelled' | 'locked' | 'unavailable' | 'indeterminate' }>;
    listTemporaryFriendsOwnDeviceSync?(serverId: string): Promise<
      { status: 'ready'; devices: { deviceId: string; name: string | null; status: 'off' | 'waiting' | 'approved' | 'closing'; category: 'nickname' | 'friendship' | 'text-history' | 'thumbnail' | 'poll' | 'checklist' | null }[] } |
      { status: 'unavailable' | 'locked' }>;
    listTemporaryPostAcceptFriends?(serverId: string): Promise<
      { status: 'ready'; items: { peerId: string; alias: string | null; devices: { deviceId: string; selected: boolean }[] }[] } |
      { status: 'unavailable' }>;
    chooseTemporaryPostAcceptFriend?(serverId: string, peerId: string, peerDeviceId: string): Promise<
      { status: 'active' | 'waiting' | 'cancelled' | 'unavailable' }>;
    changeTemporaryFriendsOwnDeviceSync?(serverId: string, peerDeviceId: string, action: 'approve' | 'approve-friendship' | 'approve-text-history' | 'approve-thumbnail' | 'approve-poll' | 'approve-checklist' | 'revoke'): Promise<
      { status: 'waiting' | 'approved' | 'closing' | 'closed' | 'unavailable' | 'locked' | 'cancelled' }>;
    queueTemporaryFriendsOwnDeviceTextTransfer?(serverId: string, peerDeviceId: string, peerId: string,
      role: 'sender' | 'recipient'): Promise<{ status: 'queued' | 'unavailable' | 'locked' | 'cancelled' }>;
    queueTemporaryFriendsOwnDeviceThumbnailTransfer?(serverId: string, peerDeviceId: string, peerId: string,
      role: 'sender' | 'recipient', messageId?: string | null): Promise<{ status: 'queued' | 'unavailable' | 'locked' | 'cancelled' }>;
    queueTemporaryFriendsOwnDeviceInteractiveTransfer?(serverId: string, peerDeviceId: string, peerId: string,
      role: 'sender' | 'recipient', category: 'poll' | 'checklist'): Promise<
        { status: 'queued' | 'capacity-exceeded' | 'delivery-unconfirmed' | 'renew-required' | 'update-required' | 'scanning' | 'complete' | 'unavailable' | 'locked' | 'cancelled';
          pendingEvents?: number; hasMore?: boolean }>;
    checkTemporaryFriendsOwnDeviceThumbnailSource?(serverId: string, peerDeviceId: string, peerId: string,
      messageId: string): Promise<{ status: 'ready' | 'none' | 'unavailable' | 'locked' }>;
    listTemporaryFriendsRelationships?(serverId: string): Promise<
      { status: 'ready'; contacts: { peerId: string; sourceDeviceId: string }[] } | { status: 'unavailable' }>;
    approveTemporaryFriendsRelationship?(serverId: string, sourceDeviceId: string, peerId: string): Promise<
      { status: 'waiting' | 'installed' | 'unavailable' | 'cancelled' }>;
    listTemporaryFriendsDeliveryRenewals?(serverId: string): Promise<
      { status: 'ready'; routes: { peerId: string; peerDeviceId: string; pending: boolean }[] } | { status: 'unavailable' }>;
    renewTemporaryFriendsDelivery?(serverId: string, peerId: string, peerDeviceId: string): Promise<
      { status: 'waiting' | 'committed' | 'unavailable' | 'cancelled' }>;
    previewFriendsRelayChoices?(text: string): Promise<FriendsRelayChoicePreview>;
    listFriendsRelaySelections?(cursor?: string | null): Promise<FriendsRelaySelectionPage>;
    readFriendsCommonCommunityHostPin?(peerId: string, bundle: string): Promise<
      { status: 'ready'; issuerKeyId: string | null } | { status: 'unavailable' }>;
    installFriendsCommonCommunityHostPin?(peerId: string, bundle: string, fingerprint: string): Promise<
      { status: 'ready'; issuerKeyId: string } | { status: 'unavailable' }>;
    readFriendsCommonCommunityAvailability?(): Promise<{ status: 'ready' | 'unavailable' }>;
    activateFriendsCommonCommunity?(peerId: string, bundle: string): Promise<
      { status: 'waiting-peer' | 'waiting' | 'unavailable' }>;
    revokeFriendsCommonCommunity?(peerId: string, bundle: string): Promise<
      { status: 'revoked' | 'local-revoked' | 'unavailable' }>;
    readFriendsCommonCommunityCard?(peerId: string, bundle: string): Promise<
      { status: 'ready'; serverId: string; expiresAtMs: number } | { status: 'unavailable' }>;
    listFriendsRelayCandidates?(peerId: string): Promise<FriendsRelayCandidateList>;
    offerFriendsRelayCandidate?(peerId: string, token: string): Promise<{ status: 'queued' | 'submitted' } | FriendsRelayCandidateError>;
    checkFriendsRelayCandidate?(peerId: string, token: string): Promise<FriendsRelayCandidateCheck>;
    confirmFriendsRelayCandidate?(peerId: string, token: string): Promise<FriendsRelayCandidateCheck | { status: 'cancelled' }>;
    friendsRelayInvitationPreview?(code: string): Promise<FriendsRelayAdmissionInvitationPreview>;
    friendsRelayInvitationApply?(token: string): Promise<{ status: FriendsRelayAdmissionInvitationOutcome }>;
    readFriendsRelayDenylist?(): Promise<{ status: 'ready'; relayIds: string[]; autoAdd?: boolean } | { status: 'unavailable' }>;
    changeFriendsRelayDenylist?(input: { relayId: string } & ({ denied: true; peerProfileId: string } | { denied: false })):
      Promise<{ status: 'updated' | 'unchanged' | 'unavailable' }>;
    setFriendsRelayAutoAdd?(enabled: boolean): Promise<{ status: 'updated' | 'unchanged' | 'unavailable' }>;
    copyFriendsRelayReport?(input: { peerProfileId: string; route: FriendsRelaySelectionRow['route'];
      includePeerProfileId: boolean; details: string }): Promise<{ status: 'copied' | 'unavailable' }>;
    probeFriendsRelaySelection?(peerId: string, route: FriendsRelaySelectionRow['route']): Promise<FriendsRelaySelectionProbeResult>;
    previewFriendsRelayRevocation?(peerId: string): Promise<FriendsRelayChoicePreview>;
    applyFriendsRelayChoice?(token: string): Promise<FriendsRelayChoiceResult>;
    friendsRelayEnrollmentPreview?(peerProfileId: string): Promise<FriendsRelayEnrollmentPreview>;
    friendsRelayLocalEnrollmentPreview?(serverId: string): Promise<{ status: 'ready'; token: string } | { status: 'unavailable' }>;
    friendsRelayLocalEnrollmentApply?(token: string): Promise<FriendsRelayEnrollmentResult & { canStartFirstContact?: true }>;
    friendsRelayEnrollmentApply?(token: string): Promise<FriendsRelayEnrollmentResult>;
    readFriendsHistory?(peerId: string, cursor?: string | null): Promise<FriendsHistoryPage>;
    removeFriendsHistoryMessage?(peerId: string, messageId: string, direction?: 'outgoing'): Promise<FriendsHistoryRemoveResult>;
    clearFriendsHistory?(peerId: string, scope?: 'conversation'): Promise<FriendsHistoryClearResult>;
    setFriendsMessageBookmark?(peerId: string, messageId: string, bookmarked: boolean, direction?: 'incoming' | 'outgoing'): Promise<FriendsMessageBookmarkResult>;
    listFriendsMessageBookmarks?(peerId: string, cursor?: string | null): Promise<FriendsHistoryPage>;
    getFriendsNotificationPreferences?(peerId: string | null): Promise<FriendsNotificationPreferencesResult<'ready'>>;
    getFriendsWindowsNotificationCapabilities?(): Promise<{ available: boolean; markRead: boolean }>;
    getFriendsReadReceiptPreferences?(peerId: string | null): Promise<FriendsReadReceiptPreferencesResult<'ready'>>;
    setFriendsReadReceiptPreferences?(peerId: string | null, mode: FriendsReadReceiptMode): Promise<FriendsReadReceiptPreferencesResult<'updated'>>;
    setFriendsNotificationPreferences?(peerId: string | null, mode: FriendsNotificationPreferences['mode'],
      preview: FriendsNotificationPreferences['preview'], mute: FriendsNotificationMute):
      Promise<FriendsNotificationPreferencesResult<'updated'>>;
    getFriendsSystemAccess?(): Promise<FriendsSystemAccess>;
    unlockPaw?(): Promise<'verified' | PawLockFailure>;
    repairPawLock?(): Promise<'repaired' | PawLockFailure>;
    getPawLockSettings?(): Promise<{ state: 'on' | 'off'; idleMinutes: 1 | 5 | 15 | 30 | null;
      availability: 'available' | 'unavailable' | 'device-missing' | 'not-configured' | 'policy-denied' | 'busy' }>;
    changePawLockSettings?(request: { enabled: boolean; idleMinutes: 1 | 5 | 15 | 30 | null }):
      Promise<'saved' | PawLockFailure>;
    lockPaw?(): Promise<boolean>;
    openPawWindowsSignInSettings?(): Promise<boolean>;
    onFriendsSystemAccessChanged?(callback: (access: FriendsSystemAccess) => void): () => void;
    searchFriendsHistory?(peerId: string | null, query: string, cursor?: string | null,
      filters?: FriendsHistorySearchFilters): Promise<FriendsHistorySearchPage>;
    openFriendsConversation?(peerId: string, cursor?: string | null): Promise<FriendsOpenConversationPage>;
    resumeFriendsConversation?(): Promise<FriendsOpenConversationPage>;
    markFriendsConversationRead?(token: string): Promise<FriendsConversationReadResult>;
    setFriendsContactAlias?(peerId: string, alias: string | null): Promise<FriendsContactAliasResult>;
    setFriendsContactIdentityConfirmation?(peerId: string, fingerprint: string | null): Promise<FriendsContactIdentityConfirmationResult>;
    setFriendsContactFavorite?(peerId: string, favorite: boolean): Promise<FriendsContactFavoriteResult>;
    setFriendsContactHidden?(peerId: string, hidden: boolean): Promise<FriendsContactHiddenResult>;
    saveFriendsDraft?(peerId: string, text: string, token: string): Promise<FriendsDraftSaveResult>;
    prepareFriendsLinkPreview?(input: { peerId: string; token: string; text: string; href: string }): Promise<
      { status: 'ready'; text: string } | { status: 'none' | 'unavailable' | 'locked' }
    >;
    sendFriendsConversation?(peerId: string, text: string, token: string, replyTo?: FriendsReplyTarget): Promise<FriendsConversationSendResult>;
    listFriendsAlternateDevices?(peerId: string, token: string): Promise<FriendsAlternateDevicesResult>;
    requestFriendsAlternateDevice?(peerId: string, token: string): Promise<FriendsAlternateDeviceRequestResult>;
    listFriendsAlternateInvitations?(peerId: string, token: string): Promise<FriendsAlternateInvitationsResult>;
    acceptFriendsAlternateInvitation?(peerId: string, token: string): Promise<FriendsAlternateInvitationAcceptResult>;
    listFriendsAlternateSendTarget?(peerId: string, token: string): Promise<FriendsAlternateSendTargetResult>;
    sendFriendsAlternateText?(peerId: string, text: string, token: string): Promise<FriendsConversationSendResult>;
    listFriendsStandbySendTarget?(peerId: string, token: string): Promise<FriendsAlternateSendTargetResult>;
    sendFriendsStandbyText?(peerId: string, text: string, token: string): Promise<FriendsConversationSendResult>;
    readFriendsRelayDiagnostics?(peerId: string, token: string): Promise<FriendsRelayDiagnosticsResult>;
    readFriendsConversationUpdates?(peerId: string, token: string, cursor: string, attachmentMessageIds?: string[]): Promise<FriendsConversationUpdatesResult>;
    readFriendsDeliveryStatuses?(peerId: string, token: string, messageIds: string[]): Promise<FriendsConversationDeliveryResult>;
    retryFriendsText?(input: { peerId: string; messageId: string; token: string }): Promise<{
      status: 'queued' | 'unavailable' | 'locked' | 'invalid-request';
    }>;
    restoreFriendsPendingTextDraft?(input: { peerId: string; messageId: string; token: string; draftToken: string }): Promise<
      { status: 'restored'; draft: string; draftToken: string; sendToken?: string } |
      { status: 'draft-exists' | 'reload-required' | 'unavailable' | 'locked' | 'invalid-request' }>;
    mutateFriendsText?(input: { peerId: string; messageId: string; token: string } &
      ({ action: 'edit'; text: string } | { action: 'delete' })): Promise<{
      status: 'queued' | 'unavailable' | 'locked' | 'invalid-request';
    }>;
    setFriendsSharedPin?(input: { peerId: string; token: string; messageId: string; direction: 'incoming' | 'outgoing'; pinned: boolean }): Promise<{
      status: 'queued' | 'unchanged' | 'unavailable' | 'locked' | 'invalid-request';
    }>;
    readFriendsSharedPins?(input: { peerId: string; token: string; messages: { messageId: string; direction: 'incoming' | 'outgoing' }[] }): Promise<
      { status: 'ready'; items: { messageId: string; direction: 'incoming' | 'outgoing'; pinned: boolean }[] } |
      { status: 'unavailable' | 'locked' | 'invalid-request' }>;
    listFriendsSharedPins?(input: { peerId: string; token: string; cursor: string | null }): Promise<
      { status: 'ready'; items: { messageId: string; direction: 'incoming' | 'outgoing'; text: string }[]; nextCursor: string | null } |
      { status: 'unavailable' | 'locked' | 'invalid-request' }>;
    listFriendsConversations?(cursor?: string | null): Promise<FriendsConversationPage>;
    listFriendsContacts?(cursor?: string | null, hiddenOnly?: true, query?: string, onlineOnly?: true): Promise<FriendsDirectoryPage>;
    listFriendsRequests?(cursor?: string | null, hiddenOnly?: true, query?: string): Promise<FriendsDirectoryPage>;
    resolveFriendsRequest?(peerId: string, token: string, kind: 'accept' | 'decline'): Promise<FriendsRequestResolution>;
    cancelFriendsUnstagedRequest?(peerId: string, token: string): Promise<FriendsLocalRequestCancellation>;
    initializeFriendsStorage?(): Promise<FriendsStorageInitialization>;
    onFriendsHistoryCleared?(callback: () => void): () => void;
    onFriendsDirectoryChanged?(callback: () => void): () => void;
    getFriendsBadges?(): Promise<FriendsBadgeCounts | null>;
    onFriendsBadgesChanged?(callback: (counts: FriendsBadgeCounts | null) => void): () => void;
    onMembershipServerEvent?(callback:(event:import('./membership').ServerEvent)=>void):()=>void;
    onMembershipLiveStatus?(callback:(event:{serverId:string;live:boolean})=>void):()=>void;
    onMembershipProtectedEvent?(callback:(event:import('./membership').ProtectedServerEvent)=>void):()=>void;
    onMembershipChatChanged?(callback:(event:{serverId:string;channelId:string;delivery?:boolean;pollIds?:string[]})=>void):()=>void;
    onMembershipChanged?(callback:(event:{serverId?:string;leaveError?:string;nickname?:{profileId:string;name:string};departure?:{serverId:string;name:string;kind:'kick'|'ban'|'device-revoked'|'profile-unlinked';expiresAt?:number|null;reason?:string}})=>void):()=>void;
    onMembershipVoiceLost?(callback:(event:{serverId:string})=>void):()=>void;
    onMembershipOpenChannel?(callback:(event:{serverId:string;channelId:string;protected?:boolean})=>void):()=>void;
    onFriendsNotificationOpen?(callback: (target: { peerId: string; messageId: string }) => void): () => void;
    copyChatText?(text: string): Promise<void>;
    copyChatImage?(input: { bytes: Uint8Array; name: string }): Promise<void>;
    saveChatImage?(input: { bytes: Uint8Array; name: string }): Promise<boolean>;
    windowActive?(): Promise<boolean>;
    screenCaptureSources?(kind: 'window' | 'screen'): Promise<{ id: string; name: string; thumbnail: string; icon?: string; maxHeight?: number; available: boolean; minimized: boolean; applicationAudio?: boolean }[]>;
    readApplicationAudio?(): Promise<Uint8Array<ArrayBuffer> | undefined | null>;
    screenCaptureWindowStatus?(): Promise<boolean | undefined>;
    releaseScreenCapture?(): Promise<void>;
    recordScreenShareDiagnostic?(stage: string, data: object): void;
    selectScreenCapture?(id: string, audio: boolean, applicationAudio?: boolean): Promise<void>;
    clearScreenCapture?(): Promise<void>;
    onWindowActive?(callback: (active: boolean) => void): () => void;
    getStartInTray?(): Promise<boolean>;
    setStartInTray?(value: boolean): Promise<boolean>;
    getAutoStart?(): Promise<boolean>;
    setAutoStart?(enabled: boolean): Promise<boolean>;
    getLanguage?(): Promise<'ru' | 'en'>;
    setLanguage?(value: 'ru' | 'en'): Promise<void>;
    updateState?(): Promise<UpdateState>;
    setUpdateRooms?(rooms: { address: string; name: string }[]): Promise<void>;
    getAutoUpdate?(): Promise<boolean>;
    setAutoUpdate?(value: boolean): Promise<boolean>;
    getUpdateChannel?(): Promise<'stable' | 'preview'>;
    setUpdateChannel?(value: 'stable' | 'preview'): Promise<'stable' | 'preview'>;
    checkUpdate?(): Promise<UpdateState>;
    installUpdate?(): Promise<UpdateState>;
    onUpdate?(callback: (state: UpdateState) => void): () => void;
    copyDiagnosticCommand(address: string): Promise<void>;
    recordClientPerformance?(stage: 'chat.open.rendered' | 'media.preview.decoded' | 'media.preview.failed', ms: number): void;
    copyInvitation(address: string): Promise<void>;
    pendingInvitation(): Promise<string>;
    diagnose(address: string): Promise<{ ok: boolean; message: string; e2eeRequired?: boolean }>;
    onInvitation(callback: (address: string) => void): () => void;
    startHost(input: { port: number; name: string; nickname?: string; protocol?: 2 | 3; temporaryRelay?: boolean }): Promise<HostStatus>;
    stopHost(): Promise<void>;
    hostStatus(): Promise<HostStatus>;
    checkHost(port: number): Promise<HostCheckResult>;
    cancelHostCheck(): Promise<void>;
    onHostChanged(callback: (status: HostStatus) => void): () => void;
    capabilities(): Promise<{ native: boolean; platform: string; packaged: boolean; secureStorage: boolean }>;
    configureKeys(input: { ptt: number; mute: string; deafen: string }): Promise<{ native: boolean; failed: string[] }>;
    duck(input: { active: boolean; factor: number }): Promise<void>;
    onPtt(callback: (down: boolean) => void): () => void;
    onAction(callback: (action: string) => void): () => void;
    onSuspend(callback: () => void): () => void;
  };
}
