import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import { Modal } from './Modal';
import { Button } from './ui/Button';
import { t, useLanguage } from './i18n';
import { FriendsOwnDeviceRelay } from './FriendsOwnDeviceRelay';
import { FriendsOwnPresenceReview, type FriendsOwnPresenceReviewAccess } from './FriendsOwnPresenceReview';

export type FriendsDeviceRosterAccess = {
  list(profileId: string): Promise<FriendsDeviceRosterResult>;
  rename?(profileId: string, deviceId: string, rosterHead: string, name: string): Promise<FriendsDeviceRenameResult>;
  revoke?(profileId: string, deviceId: string, rosterHead: string): Promise<FriendsDeviceRevocationResult>;
  publish?(profileId: string, rosterHead: string): Promise<FriendsRosterPublicationResult>;
  refreshRoster?(profileId: string): Promise<FriendsRosterRefreshResult>;
  renewRoster?(profileId: string, rosterHead: string): Promise<FriendsRosterRenewResult>;
  issueTransfer?(profileId: string, deviceId: string, rosterHead: string): Promise<FriendsRosterTransferIssueResult>;
  acceptTransfer?(profileId: string, code: string): Promise<FriendsRosterTransferAcceptResult>;
  listRelays?(profileId: string, peerDeviceId: string, rosterHead: string, cursor: string | null): Promise<FriendsOwnDeviceRelayPage>;
  applyRelay?(token: string): Promise<FriendsOwnDeviceRelayResult>;
  signTransportVote?(profileId: string, peerDeviceId: string, rosterHead: string,
    reviewText: string): Promise<FriendsOwnDeviceTransportVoteResult>;
  signContentVote?(profileId: string, peerDeviceId: string, rosterHead: string,
    peerId: string, category: string, reviewText: string | null): Promise<FriendsOwnDeviceContentVoteResult>;
  checkPreviewConsent?(profileId: string, peerDeviceId: string, rosterHead: string,
    peerId: string): Promise<FriendsOwnPreviewConsentResult>;
  queuePreviewTransfer?(profileId: string, peerDeviceId: string, rosterHead: string,
    peerId: string, approvalDigest: string, role: 'sender' | 'recipient',
    messageId: string | null): Promise<FriendsOwnPreviewTransferResult>;
  checkTextConsent?(profileId: string, peerDeviceId: string, rosterHead: string,
    peerId: string): Promise<FriendsOwnPreviewConsentResult>;
  queueTextTransfer?(profileId: string, peerDeviceId: string, rosterHead: string,
    peerId: string, approvalDigest: string, role: 'sender' | 'recipient'): Promise<FriendsOwnPreviewTransferResult>;
  presenceReview?: FriendsOwnPresenceReviewAccess;
  presenceAssignment?: {
    available: NonNullable<NonNullable<Window['desktop']>['friendsPresenceAssignmentAvailable']>;
    apply: NonNullable<NonNullable<Window['desktop']>['assignFriendsPresencePublisher']>;
  };
  onClear(callback: () => void): () => void;
};

type PendingFocus =
  | { kind: 'revoke-result' | 'rename-error' | 'transfer-result' | 'roster-expired' | 'transfer-expired' }
  | { kind: 'device-action'; action: 'revoke' | 'rename' | 'transfer'; deviceId: string }
  | { kind: 'rename-input' | 'transfer-input' | 'transfer-code' };

export function FriendsDeviceRoster({ profileId, list, rename, revoke, publish, refreshRoster, renewRoster,
  issueTransfer, acceptTransfer, listRelays, applyRelay, signTransportVote, signContentVote,
  checkPreviewConsent, queuePreviewTransfer, checkTextConsent, queueTextTransfer, presenceReview, presenceAssignment, onClear }:
  FriendsDeviceRosterAccess & { profileId: string }) {
  const [open, setOpen] = useState(false);
  const [roster, setRoster] = useState<FriendsDeviceRosterResult>();
  const [refresh, setRefresh] = useState(0);
  const [pending, setPending] = useState(false);
  const [notice, setNotice] = useState<'revoked' | 'unavailable'>();
  const [publishing, setPublishing] = useState(false);
  const [publication, setPublication] = useState<FriendsRosterPublicationResult>();
  const [checking, setChecking] = useState(false);
  const [checkResult, setCheckResult] = useState<FriendsRosterRefreshResult>();
  const [renewing, setRenewing] = useState(false);
  const [renewResult, setRenewResult] = useState<FriendsRosterRenewResult>();
  const [transferEntry, setTransferEntry] = useState<{ rosterHead: string; text: string }>();
  const [transferCode, setTransferCode] = useState<Extract<FriendsRosterTransferIssueResult, { status: 'issued' }> & { rosterHead: string }>();
  const [transferring, setTransferring] = useState(false);
  const [transferNotice, setTransferNotice] = useState<'accepted' | 'unavailable' | 'expired'>();
  const [nameDraft, setNameDraft] = useState<{ deviceId: string; rosterHead: string; name: string }>();
  const [savingName, setSavingName] = useState(false);
  const [nameNotice, setNameNotice] = useState<'invalid' | 'unavailable'>();
  const [relayDevice, setRelayDevice] = useState<string>();
  const [relayApplying, setRelayApplying] = useState(false);
  const [presenceDevice, setPresenceDevice] = useState<string>();
  const [canReviewPresence, setCanReviewPresence] = useState(false);
  const [canAssignPresence, setCanAssignPresence] = useState(false);
  const [assigningPresence, setAssigningPresence] = useState(false);
  const [assignmentNotice, setAssignmentNotice] = useState<'assigned' | 'unavailable'>();
  const session = useRef<object | null>(null);
  const confirmation = useRef<object | null>(null);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const restoreFocus = useRef(false);
  const relayTrigger = useRef<HTMLButtonElement | null>(null);
  const restoreRelayFocus = useRef(false);
  const pendingFocus = useRef<PendingFocus | null>(null);
  const deviceList = useRef<HTMLUListElement>(null);
  const revokeStatus = useRef<HTMLParagraphElement>(null);
  const renameStatus = useRef<HTMLParagraphElement>(null);
  const transferStatus = useRef<HTMLParagraphElement>(null);
  const rosterStatus = useRef<HTMLParagraphElement>(null);
  const renameInput = useRef<HTMLInputElement>(null);
  const transferInput = useRef<HTMLTextAreaElement>(null);
  const transferCodeInput = useRef<HTMLTextAreaElement>(null);
  const language = useLanguage();

  const dismissRoster = useCallback((restoreEntryFocus = false) => {
    restoreFocus.current = restoreEntryFocus;
    restoreRelayFocus.current = false;
    relayTrigger.current = null;
    pendingFocus.current = null;
    session.current = null;
    setRoster(undefined);
    setRenewResult(undefined);
    setNameDraft(undefined);
    setRelayDevice(undefined);
    setRelayApplying(false);
    setPresenceDevice(undefined);
    setCanReviewPresence(false);
    setCanAssignPresence(false);
    setAssignmentNotice(undefined);
    setTransferCode(undefined);
    setTransferEntry(undefined);
    setOpen(false);
  }, []);

  useLayoutEffect(() => {
    if (!open && restoreFocus.current) {
      restoreFocus.current = false;
      if (document.hasFocus()) trigger.current?.focus();
    }
  }, [open]);

  useLayoutEffect(() => {
    if (!relayDevice && restoreRelayFocus.current) {
      restoreRelayFocus.current = false;
      if (document.hasFocus()) relayTrigger.current?.focus();
    }
  }, [relayDevice]);

  useLayoutEffect(() => {
    const request = pendingFocus.current;
    if (!request || !open || relayApplying || document.hidden || !document.hasFocus()) return;
    if (!roster && request.kind === 'device-action') {
      rosterStatus.current?.focus();
      return;
    }
    if (!roster && request.kind === 'transfer-code') {
      rosterStatus.current?.focus();
      return;
    }
    let target: HTMLElement | null | undefined;
    if (request.kind === 'device-action') {
      target = [...(deviceList.current?.querySelectorAll<HTMLButtonElement>('button[data-roster-action]') ?? [])]
        .find(button => button.dataset.rosterAction === request.action && button.dataset.deviceId === request.deviceId);
    } else if (request.kind === 'revoke-result') target = revokeStatus.current;
    else if (request.kind === 'rename-error') target = renameStatus.current;
    else if (request.kind === 'transfer-result' || request.kind === 'transfer-expired') target = transferStatus.current;
    else if (request.kind === 'roster-expired') target = rosterStatus.current;
    else if (request.kind === 'rename-input') target = renameInput.current;
    else if (request.kind === 'transfer-input') target = transferInput.current;
    else target = transferCodeInput.current;
    if (!target && roster?.status === 'ready') target = deviceList.current;
    if (!target && roster && roster.status !== 'ready') target = rosterStatus.current;
    if (!target) return;
    pendingFocus.current = null;
    target.focus();
  }, [open, relayApplying, roster, notice, nameNotice, nameDraft, transferNotice, transferCode, pending, savingName, transferring]);

  useLayoutEffect(() => {
    if (!transferCode) return;
    let timer: number | undefined;
    function checkExpiry() {
      if (!transferCode) return;
      const remaining = transferCode.expiresAtMs - Date.now();
      if (remaining > 0) timer = window.setTimeout(checkExpiry, Math.min(remaining, 86_400_000));
      else {
        pendingFocus.current = { kind: 'transfer-expired' };
        setTransferCode(undefined);
        setTransferNotice('expired');
      }
    }
    checkExpiry();
    return () => window.clearTimeout(timer);
  }, [transferCode]);

  useLayoutEffect(() => {
    if (!open) return;
    const scope = {};
    session.current = scope;
    let active = true;
    let timer: number | undefined;
    function clear() {
      active = false;
      dismissRoster();
    }
    function foregroundLost() {
      // The native confirmation blurs this window. Hide data while it is open,
      // then require both a current IPC result and a focused renderer.
      if (confirmation.current !== scope) clear();
    }
    function visibilityChanged() {
      if (document.hidden) clear();
    }
    function checkExpiry(expiresAtMs: number) {
      if (!active) return;
      const remaining = expiresAtMs - Date.now();
      if (remaining <= 0) {
        pendingFocus.current = { kind: 'roster-expired' };
        setRoster({ status: 'roster-expired' });
        setNameDraft(undefined);
        setRelayDevice(undefined);
        setPresenceDevice(undefined);
        setCanReviewPresence(false);
        setCanAssignPresence(false);
        setAssignmentNotice(undefined);
        setTransferCode(undefined);
        setTransferEntry(undefined);
      }
      else timer = window.setTimeout(() => checkExpiry(expiresAtMs), Math.min(remaining, 86_400_000));
    }
    const unsubscribe = onClear(foregroundLost);
    window.addEventListener('blur', foregroundLost);
    document.addEventListener('visibilitychange', visibilityChanged);
    void (async () => {
      try {
        const result = await list(profileId);
        if (!active || document.hidden || !document.hasFocus()) return;
        if (result.status === 'locked') { clear(); return; }
        setNameDraft(draft => result.status === 'ready' && draft?.rosterHead === result.rosterHead &&
          result.devices.some(device => device.deviceId === draft.deviceId) ? draft : undefined);
        setTransferEntry(draft => result.status === 'ready' && result.transfer?.canAccept &&
          draft?.rosterHead === result.rosterHead ? draft : undefined);
        setTransferCode(code => result.status === 'ready' && code?.rosterHead === result.rosterHead ? code : undefined);
        setRoster(result);
        if (result.status === 'ready') {
          checkExpiry(result.expiresAtMs);
          if (presenceAssignment) {
            void presenceAssignment.available(profileId).then(available => {
              if (active && !document.hidden && document.hasFocus() && Date.now() < result.expiresAtMs) {
                setCanAssignPresence(available === true);
              }
            }).catch(() => { if (active) setCanAssignPresence(false); });
          }
          if (presenceReview) {
            try {
              const available = await presenceReview.available(profileId);
              if (active && !document.hidden && document.hasFocus() && Date.now() < result.expiresAtMs) {
                setCanReviewPresence(available === true);
                if (!available) setPresenceDevice(undefined);
              }
            } catch { if (active) setCanReviewPresence(false); }
          }
        }
      } catch {
        if (active && !document.hidden && document.hasFocus()) {
          setTransferCode(undefined);
          setRoster({ status: 'unavailable' });
        }
      }
    })();
    return () => {
      active = false;
      if (session.current === scope) session.current = null;
      window.clearTimeout(timer);
      unsubscribe();
      window.removeEventListener('blur', foregroundLost);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [dismissRoster, list, onClear, open, profileId, refresh, presenceReview?.available, presenceAssignment?.available]);

  async function chooseDeviceRelay(token: string): Promise<FriendsOwnDeviceRelayResult> {
    const scope = session.current;
    if (!scope || !applyRelay || confirmation.current) return { status: 'unavailable' };
    confirmation.current = scope;
    setRelayApplying(true);
    try {
      const outcome = await applyRelay(token);
      if (session.current !== scope) return { status: 'locked' };
      if (outcome.status === 'locked' || document.hidden || !document.hasFocus()) {
        dismissRoster();
        return { status: 'locked' };
      }
      return outcome;
    } catch (error) {
      if (session.current === scope && (document.hidden || !document.hasFocus())) dismissRoster();
      throw error;
    } finally {
      if (confirmation.current === scope) confirmation.current = null;
      setRelayApplying(false);
    }
  }

  async function reviewDeviceTransportVote(peerDeviceId: string, rosterHead: string,
    reviewText: string): Promise<FriendsOwnDeviceTransportVoteResult> {
    const scope = session.current;
    if (!scope || !signTransportVote || confirmation.current) return { status: 'unavailable' };
    confirmation.current = scope;
    setRelayApplying(true);
    try {
      const outcome = await signTransportVote(profileId, peerDeviceId, rosterHead, reviewText);
      if (session.current !== scope) return { status: 'locked' };
      if (outcome.status === 'locked' || document.hidden || !document.hasFocus()) {
        dismissRoster();
        return { status: 'locked' };
      }
      return outcome;
    } finally {
      if (confirmation.current === scope) confirmation.current = null;
      setRelayApplying(false);
    }
  }

  async function reviewDeviceContentVote(peerDeviceId: string, rosterHead: string,
    peerId: string, category: string, reviewText: string | null): Promise<FriendsOwnDeviceContentVoteResult> {
    const scope = session.current;
    if (!scope || !signContentVote || confirmation.current) return { status: 'unavailable' };
    confirmation.current = scope;
    setRelayApplying(true);
    try {
      const outcome = await signContentVote(profileId, peerDeviceId, rosterHead, peerId, category, reviewText);
      if (session.current !== scope) return { status: 'locked' };
      if (outcome.status === 'locked' || document.hidden || !document.hasFocus()) {
        dismissRoster();
        return { status: 'locked' };
      }
      return outcome;
    } finally {
      if (confirmation.current === scope) confirmation.current = null;
      setRelayApplying(false);
    }
  }

  async function assignPresence(deviceId: string) {
    const scope = session.current;
    if (!scope || !presenceAssignment || !canAssignPresence || roster?.status !== 'ready' ||
        Date.now() >= roster.expiresAtMs || pending || savingName || publishing || checking || transferring || confirmation.current) return;
    confirmation.current = scope;
    setAssignmentNotice(undefined);
    setAssigningPresence(true);
    try {
      const result = await presenceAssignment.apply(profileId, deviceId, roster.rosterHead);
      if (session.current !== scope || document.hidden || !document.hasFocus()) return;
      if (result.status === 'locked') { setOpen(false); return; }
      if (result.status !== 'cancelled') setAssignmentNotice(result.status);
    } catch {
      if (session.current === scope && !document.hidden && document.hasFocus()) setAssignmentNotice('unavailable');
    } finally {
      if (confirmation.current === scope) confirmation.current = null;
      setAssigningPresence(false);
    }
  }

  async function revokeDevice(deviceId: string) {
    const scope = session.current;
    if (!scope || savingName || publishing || checking || confirmation.current || !revoke || roster?.status !== 'ready' || !roster.canRevoke) return;
    confirmation.current = scope;
    setPending(true);
    setPresenceDevice(undefined);
    setNameDraft(undefined);
    setNotice(undefined);
    setPublication(undefined);
    setCheckResult(undefined);
    let reply: FriendsDeviceRevocationResult;
    try {
      reply = await revoke(profileId, deviceId, roster.rosterHead);
    } catch {
      reply = { status: 'unavailable' };
    } finally {
      confirmation.current = null;
      setPending(false);
    }
    if (session.current !== scope) return;
    setRoster(undefined);
    if (reply.status === 'locked' || document.hidden || !document.hasFocus()) {
      setOpen(false);
      return;
    }
    pendingFocus.current = reply.status === 'cancelled'
      ? { kind: 'device-action', action: 'revoke', deviceId } : { kind: 'revoke-result' };
    if (reply.status !== 'cancelled') setNotice(reply.status);
    setRefresh(value => value + 1);
  }

  async function publishRoster() {
    const scope = session.current;
    if (!scope || savingName || publishing || checking || confirmation.current || !publish || roster?.status !== 'ready' || !roster.canRevoke) return;
    setPublishing(true);
    setPublication(undefined);
    try {
      const outcome = await publish(profileId, roster.rosterHead);
      if (session.current !== scope) return;
      if (outcome.status === 'locked' || document.hidden || !document.hasFocus()) {
        setRoster(undefined);
        setOpen(false);
        return;
      }
      setPublication(outcome);
    } catch {
      if (session.current === scope) setPublication({ status: 'unavailable' });
    } finally {
      setPublishing(false);
    }
  }

  async function renewCurrentRoster() {
    const scope = session.current;
    if (!scope || savingName || publishing || checking || transferring || renewing || confirmation.current ||
        !renewRoster || roster?.status !== 'ready' || !roster.canRenew) return;
    setRenewing(true);
    setRenewResult(undefined);
    try {
      const result = await renewRoster(profileId, roster.rosterHead);
      if (session.current !== scope) return;
      if (result.status === 'locked' || document.hidden || !document.hasFocus()) {
        dismissRoster();
        return;
      }
      setRenewResult(result);
      if (result.status === 'renewed' || result.status === 'renewed-pending') setRefresh(value => value + 1);
    } catch {
      if (session.current === scope) setRenewResult({ status: 'unavailable' });
    } finally { setRenewing(false); }
  }

  async function checkRoster() {
    const scope = session.current;
    if (!scope || savingName || publishing || checking || confirmation.current || !refreshRoster) return;
    setChecking(true);
    setPresenceDevice(undefined);
    setCheckResult(undefined);
    try {
      const outcome = await refreshRoster(profileId);
      if (session.current !== scope) return;
      if (outcome.status === 'locked' || document.hidden || !document.hasFocus()) {
        setRoster(undefined);
        setNameDraft(undefined);
        setOpen(false);
        return;
      }
      setCheckResult(outcome);
      if (outcome.status === 'updated') {
        setRoster(undefined);
        setPublication(undefined);
        setTransferCode(undefined);
        setTransferEntry(undefined);
        setRefresh(value => value + 1);
      }
    } catch {
      if (session.current === scope) setCheckResult({ status: 'unavailable' });
    } finally {
      setChecking(false);
    }
  }

  async function transferWriter(deviceId?: string) {
    const scope = session.current;
    if (!scope || savingName || confirmation.current || publishing || checking || roster?.status !== 'ready' || !roster.transfer) return;
    const rosterHead = roster.rosterHead;
    const entry = transferEntry?.rosterHead === rosterHead ? transferEntry.text.trim() : '';
    let request: (() => Promise<FriendsRosterTransferIssueResult | FriendsRosterTransferAcceptResult>) | undefined;
    if (deviceId && issueTransfer && (roster.transfer.canIssue || roster.transfer.retryTargetDeviceId === deviceId)) {
      request = () => issueTransfer(profileId, deviceId, rosterHead);
    } else if (!deviceId && acceptTransfer && roster.transfer.canAccept && entry) {
      request = () => acceptTransfer(profileId, entry);
    }
    if (!request) return;
    confirmation.current = scope;
    setPresenceDevice(undefined);
    setNameDraft(undefined);
    setTransferCode(undefined);
    setTransferNotice(undefined);
    setTransferring(true);
    let outcome: FriendsRosterTransferIssueResult | FriendsRosterTransferAcceptResult;
    try {
      outcome = await request();
    } catch {
      outcome = { status: 'unavailable' };
    } finally {
      confirmation.current = null;
      setTransferring(false);
    }
    if (session.current !== scope) return;
    if (outcome.status === 'locked' || document.hidden || !document.hasFocus()) {
      dismissRoster();
      return;
    }
    if (outcome.status === 'issued') {
      if (outcome.expiresAtMs > Date.now()) {
        pendingFocus.current = { kind: 'transfer-code' };
        setTransferCode({ ...outcome, rosterHead });
      } else {
        pendingFocus.current = { kind: 'transfer-expired' };
        setTransferNotice('expired');
      }
    }
    if (outcome.status === 'accepted') setTransferEntry(undefined);
    if (outcome.status === 'accepted' || outcome.status === 'unavailable') {
      pendingFocus.current = { kind: 'transfer-result' };
      setTransferNotice(outcome.status);
    }
    if (outcome.status === 'cancelled') pendingFocus.current = deviceId
      ? { kind: 'device-action', action: 'transfer', deviceId } : { kind: 'transfer-input' };
    if (outcome.status !== 'cancelled') {
      setPublication(undefined);
      setRenewResult(undefined);
      setCheckResult(undefined);
      setRoster(undefined);
      setRefresh(value => value + 1);
    }
  }

  async function saveName() {
    const scope = session.current;
    if (!scope || !nameDraft || !rename || savingName || publishing || checking || confirmation.current ||
        roster?.status !== 'ready' || roster.rosterHead !== nameDraft.rosterHead) return;
    setSavingName(true);
    setNameNotice(undefined);
    let reply: FriendsDeviceRenameResult;
    try { reply = await rename(profileId, nameDraft.deviceId, nameDraft.rosterHead, nameDraft.name); }
    catch { reply = { status: 'unavailable' }; }
    finally { setSavingName(false); }
    if (session.current !== scope) return;
    if (reply.status === 'locked' || document.hidden || !document.hasFocus()) {
      setNameDraft(undefined);
      setRoster(undefined);
      setOpen(false);
      return;
    }
    if (reply.status === 'invalid') {
      pendingFocus.current = { kind: 'rename-input' };
      setNameNotice('invalid');
      return;
    }
    if (reply.status === 'unavailable') {
      pendingFocus.current = { kind: 'rename-error' };
      setNameNotice('unavailable');
    } else pendingFocus.current = { kind: 'device-action', action: 'rename', deviceId: nameDraft.deviceId };
    setNameDraft(undefined);
    // Discard the old action before requesting a fresh roster. Otherwise the
    // pending focus can settle on a button that the new roster removes.
    setRoster(undefined);
    setRefresh(value => value + 1);
  }

  function publicationMessage() {
    if (publishing) return t('Публикуем реестр устройств…');
    if (publication?.status === 'unavailable') return t('Не удалось опубликовать реестр устройств.');
    if (publication?.status !== 'checked') return null;
    const { accepted, pending, quarantined } = publication;
    if (!accepted && !pending && !quarantined) return t('На этом устройстве нет действующих допусков к Relay.');
    return t('Подтвердили реестр: {0}. Ожидают обновления: {1}. В карантине: {2}.', accepted, pending, quarantined);
  }

  return <>
    <Button type="button" aria-haspopup="dialog" onClick={event => {
      trigger.current = event.currentTarget;
      setRoster(undefined);
      setNotice(undefined);
      setPublication(undefined);
      setRenewResult(undefined);
      setCheckResult(undefined);
      setNameDraft(undefined);
      setNameNotice(undefined);
      setRelayDevice(undefined);
      setPresenceDevice(undefined);
      setCanReviewPresence(false);
      setCanAssignPresence(false);
      setAssignmentNotice(undefined);
      setTransferEntry(undefined);
      setTransferCode(undefined);
      setTransferNotice(undefined);
      setOpen(true);
    }}>{t('Мои устройства Paw')}</Button>
    {open && <Modal title={t('Мои устройства Paw')} className="friends-device-roster" onClose={() => dismissRoster(true)}>
      {relayApplying && <p role="status">{t('Проверяем выбор Relay…')}</p>}
      <div className="friends-device-roster-body" hidden={relayApplying}>
      {notice && <p ref={revokeStatus} tabIndex={-1} role="status">{t(notice === 'revoked'
        ? 'Устройство отозвано в локальном реестре Paw.' : 'Не удалось отозвать устройство.')}</p>}
      {transferNotice && <p ref={transferStatus} tabIndex={-1} role="status">{t(transferNotice === 'accepted' ? 'Это устройство теперь может обновлять реестр Paw.'
        : transferNotice === 'expired' ? 'Срок действия кода передачи реестра истёк.'
        : 'Не удалось передать право обновлять реестр. Проверьте код и текущую ревизию.')}</p>}
      {assignmentNotice && <p role="status">{t(assignmentNotice === 'assigned'
        ? 'Назначение устройства для статуса сохранено.' : 'Не удалось назначить устройство для статуса.')}</p>}
      {nameNotice && <p ref={renameStatus} tabIndex={-1} role="status">{t(nameNotice === 'invalid' ? 'Проверьте имя устройства.' : 'Имя устройства не удалось сохранить.')}</p>}
      {transferring ? <p role="status">{t('Ожидаем подтверждения передачи…')}</p>
        : pending ? <p role="status">{t('Ожидаем подтверждения отзыва…')}</p> : roster?.status === 'ready' ? <>
        <p>{t('Реестр устройств действует до')} <time dateTime={new Date(roster.expiresAtMs).toISOString()}>
          {new Date(roster.expiresAtMs).toLocaleString(language === 'ru' ? 'ru-RU' : 'en-US')}</time></p>
        {rename && <p>{t('Имена устройств видны только на этом компьютере.')}</p>}
        <ul ref={deviceList} tabIndex={-1} aria-label={t('Мои устройства Paw')} className="form-fields">
          {roster.devices.map(({ deviceId, current, name, activity }) => <li key={deviceId}>
            <strong>{name || t(current ? 'Это устройство' : 'Подтверждённое устройство')}</strong>
            {name && current && <> · {t('Это устройство')}</>}<br/>
            <code>{deviceId}</code>
            {activity && <div>{t(current && activity === 'foreground-local' ? 'Paw открыт на этом устройстве' : 'Активность неизвестна')}</div>}
            {canAssignPresence && presenceAssignment && <Button type="button" variant="quiet"
              aria-label={t('Назначить устройство для статуса') + ' ' + deviceId}
              disabled={pending || publishing || checking || transferring || savingName || assigningPresence}
              onClick={() => void assignPresence(deviceId)}>{t('Назначить устройство для статуса')}</Button>}
            {!current && listRelays && applyRelay && <Button type="button" variant="quiet"
              aria-expanded={relayDevice === deviceId} aria-label={`${t('Relay для синхронизации устройства')} ${deviceId}`}
              disabled={pending || savingName || publishing || checking || transferring}
              onClick={event => {
                relayTrigger.current = event.currentTarget;
                setPresenceDevice(undefined);
                setRelayDevice(openDevice => openDevice === deviceId ? undefined : deviceId);
              }}>
              {t('Relay для синхронизации устройства')}
            </Button>}
            {!current && listRelays && applyRelay && relayDevice === deviceId && <FriendsOwnDeviceRelay key={roster.rosterHead + deviceId}
              load={cursor => listRelays(profileId, deviceId, roster.rosterHead, cursor)}
              apply={chooseDeviceRelay}
              reviewTransport={signTransportVote ? text => reviewDeviceTransportVote(deviceId, roster.rosterHead, text) : undefined}
              reviewContent={signContentVote ? (peerId, category, text) =>
                reviewDeviceContentVote(deviceId, roster.rosterHead, peerId, category, text) : undefined}
              listContacts={window.desktop?.listFriendsContacts ? cursor => window.desktop!.listFriendsContacts!(cursor) : undefined}
              readHistory={window.desktop?.readFriendsHistory ? (peerId, cursor) => window.desktop!.readFriendsHistory!(peerId, cursor) : undefined}
              checkPreview={checkPreviewConsent ? peerId =>
                checkPreviewConsent(profileId, deviceId, roster.rosterHead, peerId) : undefined}
              queuePreview={queuePreviewTransfer ? (peerId, approvalDigest, role, messageId) =>
                queuePreviewTransfer(profileId, deviceId, roster.rosterHead, peerId, approvalDigest, role, messageId) : undefined}
              checkText={checkTextConsent ? peerId =>
                checkTextConsent(profileId, deviceId, roster.rosterHead, peerId) : undefined}
              queueText={queueTextTransfer ? (peerId, approvalDigest, role) =>
                queueTextTransfer(profileId, deviceId, roster.rosterHead, peerId, approvalDigest, role) : undefined}
              onLocked={dismissRoster} onClose={() => {
                restoreRelayFocus.current = true;
                setRelayDevice(undefined);
              }}/>}
            {!current && presenceReview && canReviewPresence && <Button type="button" variant="quiet"
              aria-expanded={presenceDevice === deviceId} aria-label={t('Проверить запрос статуса') + ' ' + deviceId}
              disabled={pending || publishing || checking || transferring || savingName}
              onClick={() => {
                setRelayDevice(undefined);
                setPresenceDevice(selected => selected === deviceId ? undefined : deviceId);
              }}>
              {t('Проверить запрос статуса')}
            </Button>}
            {!current && presenceReview && canReviewPresence && presenceDevice === deviceId &&
              <FriendsOwnPresenceReview key={roster.rosterHead + deviceId}
                load={() => presenceReview.preview(profileId, deviceId, roster.rosterHead)}
                confirm={presenceReview.confirm} cancel={presenceReview.cancel} onClose={() => setPresenceDevice(undefined)}
                blocked={pending || publishing || checking || transferring || savingName}/>}
            {(rename || (!current && ((revoke && roster.canRevoke) || (issueTransfer && (roster.transfer?.canIssue ||
              roster.transfer?.retryTargetDeviceId === deviceId))))) && <div>
              {rename && nameDraft?.deviceId !== deviceId && <Button type="button" variant="quiet"
                data-roster-action="rename" data-device-id={deviceId}
                aria-label={`${t('Изменить имя устройства')} ${deviceId}`} disabled={savingName || publishing || checking || transferring}
                onClick={() => {
                  setNameNotice(undefined);
                  setNameDraft({ deviceId, rosterHead: roster.rosterHead, name: name ?? '' });
                }}>{t('Изменить имя устройства')}</Button>}
              {!current && revoke && roster.canRevoke && <Button type="button" variant="quiet" disabled={savingName || publishing || checking || transferring}
                data-roster-action="revoke" data-device-id={deviceId} aria-label={`${t('Отозвать устройство')} ${deviceId}`}
                onClick={() => void revokeDevice(deviceId)}>{t('Отозвать устройство')}</Button>}
              {!current && issueTransfer && (roster.transfer?.canIssue || roster.transfer?.retryTargetDeviceId === deviceId) && <Button type="button"
                data-roster-action="transfer" data-device-id={deviceId}
                variant="quiet" disabled={savingName || publishing || checking || transferring} aria-label={`${t(roster.transfer.fenced
                  ? 'Повторно показать код передачи' : 'Передать право обновлять реестр')} ${deviceId}`}
                onClick={() => void transferWriter(deviceId)}>{t(roster.transfer.fenced ? 'Повторно показать код передачи'
                  : 'Передать право обновлять реестр')}</Button>}
            </div>}
            {nameDraft?.deviceId === deviceId && <form className="form-fields" onSubmit={event => {
              event.preventDefault();
              void saveName();
            }}>
              <label>{t('Имя устройства')}<input ref={renameInput} type="text" maxLength={64} autoComplete="off" value={nameDraft.name}
                disabled={savingName} onChange={event => setNameDraft({ ...nameDraft, name: event.target.value })}/></label>
              <div>
                <Button type="submit" variant="primary" disabled={savingName || publishing || checking || transferring}>{t('Сохранить')}</Button>
                <Button type="button" variant="quiet" disabled={savingName} onClick={() => setNameDraft(undefined)}>{t('Отмена')}</Button>
              </div>
            </form>}
          </li>)}
        </ul>
        {publish && roster.canRevoke && <Button type="button" variant="quiet" disabled={savingName || publishing || checking || transferring}
          onClick={() => void publishRoster()}>{t('Обновить реестр на моих Relay')}</Button>}
        {renewRoster && roster.canRenew && <Button type="button" variant="quiet"
          disabled={savingName || publishing || checking || transferring || renewing}
          onClick={() => void renewCurrentRoster()}>{t('Продлить срок реестра устройств')}</Button>}
        {(renewing || renewResult) && <p role="status">{t(renewing ? 'Продлеваем реестр устройств…'
          : renewResult?.status === 'renewed' ? 'Реестр продлён. Проверка публикации завершена.'
          : renewResult?.status === 'renewed-pending' ? 'Реестр продлён. Повторите публикацию на недоступных Relay.'
          : 'Не удалось продлить реестр устройств.')}</p>}
        {roster.transfer?.fenced && !transferCode && <p role="status">{t('Передача начата. Это устройство больше не обновляет реестр.')}</p>}
        {transferCode && <div className="form-fields">
          <p>{t('Передайте код выбранному устройству и сравните код сверки.')}</p>
          <label>{t('Код передачи реестра')}<textarea ref={transferCodeInput} rows={3} readOnly spellCheck={false} value={transferCode.code}
            onFocus={event => event.currentTarget.select()}/></label>
          <label>{t('Код сверки устройств')}<textarea rows={2} readOnly spellCheck={false} value={transferCode.fingerprint.match(/.{8}/g)?.join(' ') ?? transferCode.fingerprint}
            onFocus={event => event.currentTarget.select()}/></label>
        </div>}
        {acceptTransfer && roster.transfer?.canAccept && <form className="form-fields" onSubmit={event => {
          event.preventDefault();
          void transferWriter();
        }}>
          <label>{t('Код передачи реестра')}<textarea ref={transferInput} rows={3} maxLength={12288} spellCheck={false}
            value={transferEntry?.rosterHead === roster.rosterHead ? transferEntry.text : ''} disabled={transferring}
            onChange={event => setTransferEntry({ rosterHead: roster.rosterHead, text: event.target.value })}/></label>
          <Button type="submit" variant="quiet" disabled={transferEntry?.rosterHead !== roster.rosterHead ||
            !transferEntry.text.trim() || savingName || transferring || publishing || checking}>
            {t('Проверить код передачи')}</Button>
        </form>}
        {(publishing || publication) && <p role="status">{publicationMessage()}</p>}
      </> : <p ref={rosterStatus} tabIndex={-1} role="status">{t(roster?.status === 'roster-expired' ? 'Срок действия реестра устройств истёк.'
        : roster ? 'Реестр устройств Paw недоступен.' : 'Загружаем список устройств…')}</p>}
      {!pending && refreshRoster && roster && <Button type="button" variant="quiet" disabled={savingName || checking || publishing || transferring}
        onClick={() => void checkRoster()}>{t('Проверить реестр на моих Relay')}</Button>}
      {(checking || checkResult) && <p role="status">{t(checking ? 'Проверяем реестр устройств…'
        : checkResult?.status === 'updated' ? 'Получена более свежая подписанная ревизия.'
        : checkResult?.status === 'unchanged' ? 'Relay подтвердил эту ревизию реестра.'
        : 'Не удалось подтвердить реестр на доступных Relay.')}</p>}
      </div>
    </Modal>}
  </>;
}
