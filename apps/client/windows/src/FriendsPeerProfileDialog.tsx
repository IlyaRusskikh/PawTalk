import { useEffect, useRef, useState } from 'react';
import { Avatar } from './Avatar';
import { t, useLanguage } from './i18n';
import { Modal } from './Modal';
import { Button } from './ui/Button';

export type FriendsPeerProfileAccess = {
  get(peerId: string): Promise<FriendsPeerProfileResult>;
  share(peerId: string): Promise<FriendsPeerProfileShareResult>;
  getPublication?(peerId: string): Promise<FriendsPeerProfileShareResult>;
  onChanged?(callback: () => void): () => void;
};

type ShareStatus = FriendsPeerProfileShareResult['status'] | 'sharing';
const publicationPollDelayMs = 1000;
const presenceLabels = { available: 'Готов общаться', away: 'Отошел', dnd: 'Не беспокоить' } as const;

function currentPresence(value: FriendsVisiblePresence | undefined, now: number) {
  return value && Object.hasOwn(presenceLabels, value.mode) &&
    Number.isSafeInteger(value.expiresAtMs) && value.expiresAtMs > now ? value : undefined;
}

function localAvatar(value: string | null) {
  return value && value.length <= 12000 && /^data:image\/webp;base64,[A-Za-z0-9+/]+={0,2}$/.test(value)
    ? value : undefined;
}

export function FriendsPeerProfileDialog({ peerId, get, share, getPublication, onChanged, isCurrent, onClose, onLocked,
  allowShare = true }: FriendsPeerProfileAccess & {
  peerId: string;
  isCurrent(): boolean;
  onClose(): void;
  onLocked(): void;
  allowShare?: boolean;
}) {
  const [profile, setProfile] = useState<FriendsPeerProfileResult>();
  const [reading, setReading] = useState(true);
  const [shareStatus, setShareStatus] = useState<ShareStatus>();
  const sharing = useRef(false);
  const retiredExpiry = useRef(0);
  const language = useLanguage();
  const storedPresence = profile?.status === 'ready' ? profile.presence : undefined;
  const presence = currentPresence(storedPresence, Math.max(Date.now(), retiredExpiry.current));

  useEffect(() => {
    let active = true;
    let generation = 0;
    async function read() {
      if (!active || !isCurrent()) return;
      const request = ++generation;
      setReading(true);
      setProfile(previous => previous?.status === 'ready' && previous.presence
        ? { ...previous, presence: undefined } : previous);
      try {
        const result = await get(peerId);
        if (!active || request !== generation || !isCurrent()) return;
        if (result.status === 'locked') onLocked();
        else setProfile(result);
      } catch {
        if (active && request === generation && isCurrent()) setProfile({ status: 'unavailable' });
      } finally {
        if (active && request === generation && isCurrent()) setReading(false);
      }
    }
    void read();
    const unsubscribe = onChanged?.(() => { void read(); });
    return () => { active = false; unsubscribe?.(); };
  }, [get, isCurrent, onChanged, onLocked, peerId]);

  useEffect(() => {
    if (!storedPresence) return;
    function retire(pulse: FriendsVisiblePresence) {
      if (Number.isSafeInteger(pulse.expiresAtMs)) retiredExpiry.current = Math.max(retiredExpiry.current, pulse.expiresAtMs);
      setProfile(previous => previous?.status === 'ready' && previous.presence === pulse
        ? { ...previous, presence: undefined } : previous);
    }
    if (!presence) {
      retire(storedPresence);
      return;
    }
    const remaining = presence.expiresAtMs - Date.now();
    if (remaining <= 0) {
      retire(presence);
      return;
    }
    const timeout = window.setTimeout(() => retire(presence), Math.min(2_147_483_647, remaining));
    return () => window.clearTimeout(timeout);
  }, [presence, storedPresence]);

  useEffect(() => {
    if (!allowShare || shareStatus !== 'queued' || !getPublication) return;
    let active = true;
    let timer: number;
    const readPublication = getPublication;
    async function poll() {
      if (!isCurrent()) return;
      try {
        const result = await readPublication(peerId);
        if (!active || !isCurrent()) return;
        if (result.status === 'queued') timer = window.setTimeout(poll, publicationPollDelayMs);
        else if (result.status === 'locked') onLocked();
        else setShareStatus(result.status);
      } catch {
        if (active && isCurrent()) setShareStatus('unavailable');
      }
    }
    timer = window.setTimeout(poll, publicationPollDelayMs);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [allowShare, getPublication, isCurrent, onLocked, peerId, shareStatus]);

  const waitingForPublication = shareStatus === 'queued' && !!getPublication;
  async function shareOwnProfile() {
    if (!allowShare || !profile || sharing.current || waitingForPublication || !isCurrent()) return;
    sharing.current = true;
    setShareStatus('sharing');
    try {
      const result = await share(peerId);
      if (!isCurrent()) return;
      if (result.status === 'locked') onLocked();
      else setShareStatus(result.status);
    } catch {
      if (isCurrent()) setShareStatus('unavailable');
    } finally {
      sharing.current = false;
    }
  }

  const details = profile?.status === 'ready' ? profile.details : undefined;
  const lastActive = presence?.lastActivityAtMs;
  const showActivity = lastActive !== undefined && Number.isSafeInteger(lastActive) && lastActive > 0 && lastActive <= Date.now();
  const feedback = shareStatus === 'queued' ? t('Профиль добавлен в очередь.')
    : shareStatus === 'submitted' ? t('Профиль принят узлом доставки.') : undefined;
  return <Modal title={t('Профиль друга')} className="friends-peer-profile" onClose={onClose}
    footer={allowShare && <Button type="button" onClick={() => void shareOwnProfile()}
      disabled={!profile || shareStatus === 'sharing' || waitingForPublication}>
      {t('Поделиться своим профилем')}
    </Button>}>
    {details ? <div className="form-fields">
      <div className="member-profile-preview">
        <Avatar name={details.nickname} image={localAvatar(details.avatar)}/>
        {details.nickname && <strong><bdi dir="auto">{details.nickname}</bdi></strong>}
      </div>
      {details.bio && <div><strong>{t('О себе в Paw')}</strong><p><bdi dir="auto">{details.bio}</bdi></p></div>}
      {details.customStatus && <div><strong>{t('Текст статуса')}</strong><p><bdi dir="auto">{details.customStatus}</bdi></p></div>}
    </div> : !presence && <p role="status">{t(profile ? 'Профиль друга пока недоступен.' : 'Загружаем профиль друга…')}</p>}
    <div aria-live="polite">
      {presence ? <>
        <p>{t(presenceLabels[presence.mode])}</p>
        {showActivity && <p>{t('Последняя активность')} <time dateTime={new Date(lastActive).toISOString()}>
          {new Date(lastActive).toLocaleString(language === 'ru' ? 'ru-RU' : 'en-US')}</time></p>}
      </> : !reading && profile && <p>{t('Статус недоступен')}</p>}
    </div>
    {allowShare && <>
      <p>{t('Поделиться с другом именем, аватаром, описанием и текстом статуса из вашего профиля Paw.')}</p>
      {feedback && <p role="status">{feedback}</p>}
      {shareStatus === 'unavailable' && <p role="alert">{t('Не удалось поделиться профилем. Попробуйте ещё раз.')}</p>}
    </>}
  </Modal>;
}
