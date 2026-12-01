import { useLayoutEffect, useRef, useState } from 'react';
import { Button } from './ui/Button';
import { t } from './i18n';

type Mode = 'available' | 'away' | 'dnd' | 'invisible';
type Preview = { status: 'ready'; token: string; expiresAtMs: number; mode: Mode; shareLastActivity: boolean };
export type FriendsOwnPresenceReviewResult = Preview | { status: 'unavailable' | 'locked' };
export type FriendsOwnPresenceReviewConfirmation = { status: 'confirmed' | 'unavailable' | 'locked' };
export type FriendsOwnPresenceReviewAccess = {
  available(profileId: string): Promise<boolean>;
  preview(profileId: string, requesterId: string, rosterHead: string): Promise<FriendsOwnPresenceReviewResult>;
  confirm(token: string): Promise<FriendsOwnPresenceReviewConfirmation>;
  cancel(token: string): Promise<void>;
};

const modes: Record<Mode, string> = {
  available: 'Готов общаться',
  away: 'Отошел',
  dnd: 'Не беспокоить',
  invisible: 'Невидимый',
};

export function FriendsOwnPresenceReview({ load, confirm, cancel, onClose, blocked }: {
  load(): Promise<FriendsOwnPresenceReviewResult>;
  confirm: FriendsOwnPresenceReviewAccess['confirm'];
  cancel: FriendsOwnPresenceReviewAccess['cancel'];
  onClose(): void;
  blocked: boolean;
}) {
  const [preview, setPreview] = useState<Preview>();
  const [status, setStatus] = useState<'loading' | 'ready' | 'applying' | 'confirmed' | 'unavailable'>('loading');
  const session = useRef<object | undefined>(undefined);
  const token = useRef<string | undefined>(undefined);
  const applying = useRef(false);
  const timer = useRef<number | undefined>(undefined);
  const current = (scope: object) => session.current === scope && !document.hidden && document.hasFocus();

  function discard() {
    const active = token.current;
    token.current = undefined;
    window.clearTimeout(timer.current);
    if (active) void cancel(active).catch(() => {});
  }

  useLayoutEffect(() => {
    const scope = {};
    session.current = scope;
    void (async () => {
      try {
        const result = await load();
        if (!current(scope)) {
          if (result.status === 'ready') await cancel(result.token);
          return;
        }
        if (result.status === 'locked') { onClose(); return; }
        if (result.status === 'ready' && Number.isSafeInteger(result.expiresAtMs) && result.expiresAtMs > Date.now() &&
            Object.hasOwn(modes, result.mode) && typeof result.shareLastActivity === 'boolean') {
          token.current = result.token;
          setPreview(result);
          setStatus('ready');
          timer.current = window.setTimeout(() => {
            discard();
            setPreview(undefined);
            setStatus('unavailable');
          }, Math.min(result.expiresAtMs - Date.now(), 30_000));
        } else {
          if (result.status === 'ready') await cancel(result.token);
          setStatus('unavailable');
        }
      } catch {
        if (current(scope)) setStatus('unavailable');
      }
    })();
    return () => {
      session.current = undefined;
      discard();
    };
  }, []);

  async function approve() {
    const scope = session.current;
    const selected = token.current;
    if (blocked || !scope || !current(scope) || !preview || selected !== preview.token ||
        Date.now() >= preview.expiresAtMs || applying.current) return;
    applying.current = true;
    setStatus('applying');
    let result: FriendsOwnPresenceReviewConfirmation;
    try { result = await confirm(selected); } catch { result = { status: 'unavailable' }; }
    if (!current(scope) || token.current !== selected) return;
    discard();
    setPreview(undefined);
    if (result.status === 'locked') { onClose(); return; }
    setStatus(result.status);
  }

  return <section className="form-fields" aria-label={t('Запрос статуса устройства')}>
    {preview && <div>
      <p>{t('Запрашиваемый статус: {0}', t(modes[preview.mode]))}</p>
      <p>{t(preview.shareLastActivity ? 'Другим будет видна последняя активность.' : 'Последняя активность будет скрыта.')}</p>
    </div>}
    {status !== 'ready' && <p role="status">{t(status === 'confirmed' ? 'Изменение статуса подтверждено.'
      : status === 'unavailable' ? 'Запрос статуса недоступен или устарел.' : 'Проверяем запрос статуса…')}</p>}
    <div>
      {preview && <Button type="button" variant="primary" disabled={blocked || status !== 'ready'}
        onClick={() => void approve()}>{t('Подтвердить изменение статуса')}</Button>}
      <Button type="button" variant="quiet" onClick={onClose}>{t(preview ? 'Отмена' : 'Закрыть')}</Button>
    </div>
  </section>;
}
