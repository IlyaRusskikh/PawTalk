import { useEffect, useRef, useState } from 'react';
import { Avatar } from './Avatar';
import { t } from './i18n';
import { Modal } from './Modal';
import { Button } from './ui/Button';

export type FriendsPeerProfileAccess = {
  get(peerId: string): Promise<FriendsPeerProfileResult>;
  share(peerId: string): Promise<FriendsPeerProfileShareResult>;
  getPublication?(peerId: string): Promise<FriendsPeerProfileShareResult>;
};

type ShareStatus = FriendsPeerProfileShareResult['status'] | 'sharing';
const publicationPollDelayMs = 1000;

function localAvatar(value: string | null) {
  return value && value.length <= 12000 && /^data:image\/webp;base64,[A-Za-z0-9+/]+={0,2}$/.test(value)
    ? value : undefined;
}

export function FriendsPeerProfileDialog({ peerId, get, share, getPublication, isCurrent, onClose, onLocked }: FriendsPeerProfileAccess & {
  peerId: string;
  isCurrent(): boolean;
  onClose(): void;
  onLocked(): void;
}) {
  const [profile, setProfile] = useState<FriendsPeerProfileResult>();
  const [shareStatus, setShareStatus] = useState<ShareStatus>();
  const sharing = useRef(false);

  useEffect(() => {
    let active = true;
    if (isCurrent()) {
      void (async () => {
        try {
          const result = await get(peerId);
          if (!active || !isCurrent()) return;
          if (result.status === 'locked') onLocked();
          else setProfile(result);
        } catch {
          if (active && isCurrent()) setProfile({ status: 'unavailable' });
        }
      })();
    }
    return () => { active = false; };
  }, [get, isCurrent, onLocked, peerId]);

  useEffect(() => {
    if (shareStatus !== 'queued' || !getPublication) return;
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
  }, [getPublication, isCurrent, onLocked, peerId, shareStatus]);

  const waitingForPublication = shareStatus === 'queued' && !!getPublication;
  async function shareOwnProfile() {
    if (!profile || sharing.current || waitingForPublication || !isCurrent()) return;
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
  const feedback = shareStatus === 'queued' ? t('Профиль добавлен в очередь.')
    : shareStatus === 'submitted' ? t('Профиль принят узлом доставки.') : undefined;
  return <Modal title={t('Профиль друга')} className="friends-peer-profile" onClose={onClose}
    footer={<Button type="button" onClick={() => void shareOwnProfile()}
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
    </div> : <p role="status">{t(profile ? 'Профиль друга пока недоступен.' : 'Загружаем профиль друга…')}</p>}
    <p>{t('Поделиться с другом именем, аватаром, описанием и текстом статуса из вашего профиля Paw.')}</p>
    {feedback && <p role="status">{feedback}</p>}
    {shareStatus === 'unavailable' && <p role="alert">{t('Не удалось поделиться профилем. Попробуйте ещё раз.')}</p>}
  </Modal>;
}
