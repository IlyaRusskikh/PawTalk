import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { Modal } from './Modal';
import { Button } from './ui/Button';
import { t, useLanguage } from './i18n';

export type FriendsNotificationsAccess = {
  get: NonNullable<NonNullable<Window['desktop']>['getFriendsNotificationPreferences']>;
  set: NonNullable<NonNullable<Window['desktop']>['setFriendsNotificationPreferences']>;
  readReceipts?: {
    get(peerId: string | null): Promise<FriendsReadReceiptPreferencesResult<'ready'> | { status: 'busy' }>;
    set(peerId: string | null, mode: FriendsReadReceiptMode): Promise<FriendsReadReceiptPreferencesResult<'updated'> | { status: 'busy' }>;
  };
};

const modeLabels = { all: 'Все уведомления', silent: 'Без звука', off: 'Выключены', inherit: 'Наследовать' } as const;
const previewLabels = { generic: 'Без имени и текста', name: 'Только имя', full: 'Имя и текст', inherit: 'Наследовать' } as const;
const muteLabels = { keep: 'Без изменений', clear: 'Снять временное отключение', hour: 'Отключить на час',
  day: 'Отключить на день' } as const;

const receiptLabels = { on: 'Включены', off: 'Выключены', inherit: 'Наследовать' } as const;

export function FriendsNotificationDialog({ peerId, get, set, readReceipts, onClear, onClose, onPrivacyDismiss }: FriendsNotificationsAccess & {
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
  const [windowsCapabilities, setWindowsCapabilities] = useState<{ available: boolean; markRead: boolean }>();
  const [receiptPreferences, setReceiptPreferences] = useState<{ mode: FriendsReadReceiptMode; effective: boolean }>();
  const [receiptActivity, setReceiptActivity] = useState<'loading' | 'saving' | null>(null);
  const [receiptError, setReceiptError] = useState<'load' | 'save' | null>(null);
  const active = useRef(false);
  const pending = useRef(false);
  const epoch = useRef(0);
  const pendingFocus = useRef<'load' | 'save' | 'receipt' | null>(null);
  const modeControl = useRef<HTMLSelectElement>(null);
  const receiptControl = useRef<HTMLSelectElement>(null);
  const language = useLanguage();
  const changed = stored && (mode !== stored.mode || preview !== stored.preview || mute !== 'keep');
  const peerScope = peerId !== null;
  const windowsNotices = Boolean(window.desktop?.onFriendsNotificationOpen);
  const getWindowsCapabilities = window.desktop?.getFriendsWindowsNotificationCapabilities;
  const saving = activity === 'saving' || receiptActivity === 'saving';
  const receiptModes: FriendsReadReceiptMode[] = peerScope ? ['inherit', 'on', 'off'] : ['on', 'off'];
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
      pendingFocus.current = null;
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

  function dismissForPrivacy() {
    active.current = false;
    pendingFocus.current = null;
    epoch.current++;
    onPrivacyDismiss();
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
      } else if (result.status === 'locked' || result.status === 'identity-required') dismissForPrivacy();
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
      if (result.status === 'updated') {
        pendingFocus.current = null;
        onClose();
      }
      else if (result.status === 'locked' || result.status === 'identity-required') dismissForPrivacy();
      else setError('save');
    } catch {
      if (mayDisplay(current)) setError('save');
    } finally {
      pending.current = false;
      if (mayDisplay(current)) setActivity(null);
    }
  }

  async function applyReceiptPreference(next?: FriendsReadReceiptMode) {
    if (!readReceipts || pending.current || !mayDisplay(epoch.current) ||
        (next && (next === receiptPreferences?.mode || !receiptModes.includes(next)))) return;
    const current = ++epoch.current;
    const expected = next ? 'updated' : 'ready';
    pending.current = true;
    setReceiptActivity(next ? 'saving' : 'loading');
    setReceiptError(null);
    try {
      const result = await (next ? readReceipts.set(peerId, next) : readReceipts.get(peerId));
      if (!mayDisplay(current)) return;
      if (result.status === 'locked') dismissForPrivacy();
      else if (result.status === expected && receiptModes.includes(result.mode)) {
        setReceiptPreferences({ mode: result.mode, effective: result.effective });
      } else setReceiptError(next ? 'save' : 'load');
    } catch {
      if (mayDisplay(current)) setReceiptError(next ? 'save' : 'load');
    } finally {
      pending.current = false;
      if (mayDisplay(current)) setReceiptActivity(null);
    }
  }

  useEffect(() => {
    let entered = true;
    queueMicrotask(async () => {
      if (!entered) return;
      await load();
      if (entered) await applyReceiptPreference();
    });
    return () => { entered = false; };
  }, []);

  useEffect(() => {
    if (!getWindowsCapabilities) return;
    let entered = true;
    void getWindowsCapabilities().then(result => {
      if (entered && active.current) setWindowsCapabilities(result);
    }).catch(() => {});
    return () => { entered = false; };
  }, [getWindowsCapabilities]);

  useLayoutEffect(() => {
    const request = pendingFocus.current;
    if (!request || !active.current || document.hidden || !document.hasFocus()) return;
    if (request === 'load' && activity !== null) return;
    if (request === 'save' && activity !== null) return;
    if (request === 'receipt' && receiptActivity !== null) return;
    const target = request === 'receipt' ? receiptControl.current : request === 'load' && stored
      ? modeControl.current : document.querySelector<HTMLDialogElement>('dialog.friends-notification-preferences[open]')
        ?.querySelector<HTMLElement>('.modal-error');
    if (!target) return;
    pendingFocus.current = null;
    if (target.classList.contains('modal-error')) target.tabIndex = -1;
    target.focus();
  }, [activity, error, stored, receiptActivity, receiptError, receiptPreferences]);

  return <Modal className="friends-notification-preferences" title={t(peerScope ? 'Уведомления диалога' : 'Личные уведомления')}
    onClose={() => { if (!saving) onClose(); }}
    error={error === 'load' ? t('Не удалось загрузить настройки уведомлений.') :
      error === 'save' ? t('Не удалось сохранить настройки уведомлений.') : undefined}>
    <form onSubmit={event => {
      event.preventDefault();
      if (changed) pendingFocus.current = 'save';
      void save();
    }}>
      {activity === 'loading' && <p role="status">{t('Загружаем настройки уведомлений…')}</p>}
      <div className="form-fields">
        {stored && <>
          <label>{t('Режим уведомлений')}
            <select ref={modeControl} value={mode} disabled={activity === 'saving'} onChange={event => setMode(event.target.value as typeof mode)}>
              {rawModes.map(value => <option value={value} key={value}>{t(modeLabels[value])}</option>)}
            </select>
          </label>
          {!windowsNotices && <label>{t('Предпросмотр')}
            <select value={preview} disabled={activity === 'saving'} onChange={event => setPreview(event.target.value as typeof preview)}>
              {rawPreviews.map(value => <option value={value} key={value}>{t(previewLabels[value])}</option>)}
            </select>
          </label>}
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
          {windowsNotices && (windowsCapabilities?.available === false ?
            <p>{t('Системные уведомления Windows недоступны на этом устройстве.')}</p> :
            <p>{t('Windows может показать уведомление о сообщении, полученном при активном окне Paw. Прочитать сообщение или ответить можно в диалоге.')}</p>)}
          {windowsNotices && windowsCapabilities?.markRead && <p>{t('Пока Paw разблокирован и активен, первое непрочитанное сообщение можно пометить прочитанным из уведомления, если это текст.')}</p>}
        </>}
        {receiptPreferences && <label>{t('Квитанции прочтения')}
          <select ref={receiptControl} className="friends-read-receipt-mode" value={receiptPreferences.mode} disabled={saving}
            onChange={event => {
              pendingFocus.current = 'receipt';
              void applyReceiptPreference(event.target.value as FriendsReadReceiptMode);
            }}>
            {receiptModes.map(value => <option value={value} key={value}>{t(receiptLabels[value])}</option>)}
          </select>
          <small>{t('Эта настройка сохраняется сразу.')}</small>
        </label>}
        {peerScope && receiptPreferences?.mode === 'inherit' && <p>{t('Общая настройка квитанций: {0}',
          t(receiptLabels[receiptPreferences.effective ? 'on' : 'off']))}</p>}
        {receiptActivity === 'loading' && <p role="status">{t('Загружаем настройку квитанций…')}</p>}
        {receiptActivity === 'saving' && <p role="status">{t('Сохраняем настройку квитанций…')}</p>}
        {receiptError === 'save' && <p role="alert" className="text-error">{t('Не удалось сохранить настройку квитанций.')}</p>}
        {receiptError === 'load' && <div>
          <p role="alert" className="text-error">{t('Не удалось загрузить настройку квитанций.')}</p>
          <Button type="button" disabled={activity !== null} onClick={() => void applyReceiptPreference()}>
            {t('Повторить загрузку квитанций')}
          </Button>
        </div>}
      </div>
      {activity === 'saving' && <p role="status">{t('Сохраняем…')}</p>}
      <div className="modal-actions">
        <Button type="button" disabled={saving} onClick={onClose}>{t('Отмена')}</Button>
        {error === 'load' ? <Button type="button" disabled={receiptActivity !== null} onClick={() => {
          pendingFocus.current = 'load';
          void load();
        }}>{t('Повторить')}</Button> :
          <Button type="submit" variant="primary" disabled={!changed || activity !== null || receiptActivity !== null}>{t('Сохранить')}</Button>}
      </div>
    </form>
  </Modal>;
}
