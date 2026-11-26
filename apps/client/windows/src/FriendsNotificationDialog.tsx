import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { Modal } from './Modal';
import { Button } from './ui/Button';
import { t, useLanguage } from './i18n';

export type FriendsNotificationsAccess = {
  get: NonNullable<NonNullable<Window['desktop']>['getFriendsNotificationPreferences']>;
  set: NonNullable<NonNullable<Window['desktop']>['setFriendsNotificationPreferences']>;
};

const modeLabels = { all: 'Все уведомления', silent: 'Без звука', off: 'Выключены', inherit: 'Наследовать' } as const;
const previewLabels = { generic: 'Без имени и текста', name: 'Только имя', full: 'Имя и текст', inherit: 'Наследовать' } as const;
const muteLabels = { keep: 'Без изменений', clear: 'Снять временное отключение', hour: 'Отключить на час',
  day: 'Отключить на день' } as const;

export function FriendsNotificationDialog({ peerId, get, set, onClear, onClose, onPrivacyDismiss }: FriendsNotificationsAccess & {
  peerId: string | null;
  onClear(callback: () => void): () => void;
  onClose(): void;
  onPrivacyDismiss(): void;
}) {
  const [stored, setStored] = useState<FriendsNotificationPreferences | null>(null);
  const [effective, setEffective] = useState<FriendsEffectiveNotificationPreferences>();
  const [mode, setMode] = useState<FriendsNotificationPreferences['mode']>('all');
  const [preview, setPreview] = useState<FriendsNotificationPreferences['preview']>('generic');
  const [mute, setMute] = useState<FriendsNotificationMute>('keep');
  const [activity, setActivity] = useState<'loading' | 'saving' | null>('loading');
  const [error, setError] = useState<'load' | 'save' | null>(null);
  const [expiredMuteDeadline, setExpiredMuteDeadline] = useState<number>();
  const active = useRef(false);
  const pending = useRef(false);
  const epoch = useRef(0);
  const language = useLanguage();
  const changed = stored && (mode !== stored.mode || preview !== stored.preview || mute !== 'keep');
  const peerScope = peerId !== null;
  const rawModes: Array<keyof typeof modeLabels> = peerScope ? ['inherit', 'all', 'silent', 'off'] : ['all', 'silent', 'off'];
  const rawPreviews: Array<keyof typeof previewLabels> = peerScope ? ['inherit', 'generic', 'name', 'full'] : ['generic', 'name', 'full'];
  const muteUntil = effective?.muteUntilMs ?? stored?.muteUntilMs;
  const mutedUntil = typeof muteUntil === 'number' && muteUntil !== expiredMuteDeadline && muteUntil > Date.now()
    ? new Date(muteUntil) : null;

  useEffect(() => {
    if (typeof muteUntil !== 'number') return;
    let timer: number;
    function refreshMute() {
      if (typeof muteUntil !== 'number') return;
      const remaining = muteUntil - Date.now();
      if (remaining <= 0) setExpiredMuteDeadline(muteUntil);
      else timer = window.setTimeout(refreshMute, Math.min(remaining, 86_400_000));
    }
    refreshMute();
    return () => window.clearTimeout(timer);
  }, [muteUntil]);

  useLayoutEffect(() => {
    active.current = true;
    function invalidate() {
      active.current = false;
      epoch.current++;
    }
    function dismiss() {
      invalidate();
      onPrivacyDismiss();
    }
    function visibilityChanged() {
      if (document.hidden) dismiss();
    }
    const unsubscribe = onClear(dismiss);
    window.addEventListener('blur', dismiss);
    document.addEventListener('visibilitychange', visibilityChanged);
    return () => {
      invalidate();
      unsubscribe();
      window.removeEventListener('blur', dismiss);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [onClear, onPrivacyDismiss]);

  function mayDisplay(current: number) {
    return active.current && current === epoch.current && !document.hidden && document.hasFocus();
  }

  async function load() {
    if (pending.current || !mayDisplay(epoch.current)) return;
    const current = ++epoch.current;
    pending.current = true;
    setActivity('loading');
    setError(null);
    try {
      const result = await get(peerId);
      if (!mayDisplay(current)) return;
      if (result.status === 'ready') {
        setStored(result.preferences);
        setEffective(result.effective);
        setMode(result.preferences.mode);
        setPreview(result.preferences.preview);
        setMute('keep');
      } else if (result.status === 'locked' || result.status === 'identity-required') onPrivacyDismiss();
      else setError('load');
    } catch {
      if (mayDisplay(current)) setError('load');
    } finally {
      pending.current = false;
      if (mayDisplay(current)) setActivity(null);
    }
  }

  async function save() {
    if (!changed || pending.current || !mayDisplay(epoch.current)) return;
    const current = ++epoch.current;
    pending.current = true;
    setActivity('saving');
    setError(null);
    try {
      const result = await set(peerId, mode, preview, mute);
      if (!mayDisplay(current)) return;
      if (result.status === 'updated') onClose();
      else if (result.status === 'locked' || result.status === 'identity-required') onPrivacyDismiss();
      else setError('save');
    } catch {
      if (mayDisplay(current)) setError('save');
    } finally {
      pending.current = false;
      if (mayDisplay(current)) setActivity(null);
    }
  }

  useEffect(() => {
    let entered = true;
    queueMicrotask(() => { if (entered) void load(); });
    return () => { entered = false; };
  }, []);

  return <Modal className="friends-notification-preferences" title={t(peerScope ? 'Уведомления диалога' : 'Личные уведомления')}
    onClose={() => { if (activity !== 'saving') onClose(); }}
    error={error === 'load' ? t('Не удалось загрузить настройки уведомлений.') :
      error === 'save' ? t('Не удалось сохранить настройки уведомлений.') : undefined}>
    <form onSubmit={event => { event.preventDefault(); void save(); }}>
      {activity === 'loading' && <p role="status">{t('Загружаем настройки уведомлений…')}</p>}
      {stored && <div className="form-fields">
        <label>{t('Режим уведомлений')}
          <select value={mode} disabled={activity === 'saving'} onChange={event => setMode(event.target.value as typeof mode)}>
            {rawModes.map(value => <option value={value} key={value}>{t(modeLabels[value])}</option>)}
          </select>
        </label>
        <label>{t('Предпросмотр')}
          <select value={preview} disabled={activity === 'saving'} onChange={event => setPreview(event.target.value as typeof preview)}>
            {rawPreviews.map(value => <option value={value} key={value}>{t(previewLabels[value])}</option>)}
          </select>
        </label>
        <label>{t('Временно отключить')}
          <select value={mute} disabled={activity === 'saving'} onChange={event => setMute(event.target.value as typeof mute)}>
            {(Object.keys(muteLabels) as FriendsNotificationMute[]).map(value =>
              <option value={value} key={value}>{t(muteLabels[value])}</option>)}
          </select>
        </label>
        {peerScope && effective && <p>{t('Действующий режим: {0}', t(modeLabels[effective.mode]))}</p>}
        {mutedUntil && !Number.isNaN(mutedUntil.getTime()) &&
          <p>{t('Уведомления отключены до {0}', mutedUntil.toLocaleString(language))}</p>}
        {peerScope && <p>{t('Общие ограничения действуют во всех диалогах.')}</p>}
      </div>}
      {activity === 'saving' && <p role="status">{t('Сохраняем…')}</p>}
      <div className="modal-actions">
        <Button type="button" disabled={activity === 'saving'} onClick={onClose}>{t('Отмена')}</Button>
        {error === 'load' ? <Button type="button" onClick={() => void load()}>{t('Повторить')}</Button> :
          <Button type="submit" variant="primary" disabled={!changed || activity !== null}>{t('Сохранить')}</Button>}
      </div>
    </form>
  </Modal>;
}
