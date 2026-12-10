import { useCallback, useId, useLayoutEffect, useRef, useState } from 'react';
import { Avatar } from './Avatar';
import { AvatarEditor } from './AvatarEditor';
import { Toggle } from './Controls';
import { t } from './i18n';
import { Button } from './ui/Button';

export type FriendsProfileDetailsAccess = {
  get(profileId: string): Promise<FriendsProfileDetailsResult>;
  set(profileId: string, details: FriendsLocalProfileDetails): Promise<FriendsProfileDetailsResult>;
  onClear(callback: () => void): () => void;
};

type Editor = { status: 'hidden' | 'loading' | 'locked' | 'unavailable' } |
  { status: 'ready'; saved: FriendsLocalProfileDetails; draft: FriendsLocalProfileDetails; notice?: 'saved' | 'invalid' | 'unavailable';
    presencePolicy?: FriendsPresencePolicyProjection['status'] };

const presenceLabels = {
  available: 'Готов общаться',
  away: 'Отошел',
  dnd: 'Не беспокоить',
  invisible: 'Невидимый',
} as const;

const presencePolicyLabels = {
  'pending-confirmation': 'Сохранённая настройка присутствия ожидает подтверждения назначенного устройства.',
  confirmed: 'Назначенное устройство подтвердило сохранённую настройку присутствия.',
  unavailable: 'Статус подтверждения настройки присутствия недоступен.',
} as const;

function foreground() {
  return !document.hidden && document.hasFocus();
}

export function FriendsProfileDetails({ profileId, get, set, onClear }: FriendsProfileDetailsAccess & { profileId: string }) {
  const heading = useId();
  const [editor, setEditor] = useState<Editor>({ status: 'hidden' });
  const [saving, setSaving] = useState(false);
  const [checkingPresence, setCheckingPresence] = useState(false);
  const [avatarFile, setAvatarFile] = useState<File>();
  const picker = useRef<HTMLInputElement>(null);
  const region = useRef<HTMLElement>(null);
  const focusAfterOperation = useRef<'read' | 'save' | null>(null);
  const pendingAvatar = useRef<File | undefined>(undefined);
  const operation = useRef(0);
  const pendingSave = useRef(false);
  const presenceRequest = useRef<symbol | null>(null);

  const read = useCallback(async () => {
    if (pendingSave.current || !foreground()) return;
    const token = ++operation.current;
    setEditor({ status: 'loading' });
    const result = await get(profileId).catch(() => ({ status: 'unavailable' as const }));
    if (operation.current !== token || !foreground()) return;
    if (result.status === 'ready') {
      setEditor({ status: 'ready', saved: result.details, draft: result.details, presencePolicy: result.presencePolicy?.status });
      if (pendingAvatar.current) setAvatarFile(pendingAvatar.current);
    } else {
      setEditor({ status: result.status === 'locked' ? 'locked' : 'unavailable' });
    }
    pendingAvatar.current = undefined;
  }, [get, profileId]);

  useLayoutEffect(() => {
    setCheckingPresence(false);
    function clear() {
      operation.current++;
      focusAfterOperation.current = null;
      presenceRequest.current = null;
      setCheckingPresence(false);
      pendingAvatar.current = undefined;
      setAvatarFile(undefined);
      setEditor({ status: 'hidden' });
    }
    function visibility() { if (document.hidden) clear(); }
    const unsubscribe = onClear(clear);
    window.addEventListener('blur', clear);
    document.addEventListener('visibilitychange', visibility);
    void read();
    return () => {
      operation.current++;
      presenceRequest.current = null;
      pendingAvatar.current = undefined;
      unsubscribe();
      window.removeEventListener('blur', clear);
      document.removeEventListener('visibilitychange', visibility);
    };
  }, [onClear, read]);

  useLayoutEffect(() => {
    const request = focusAfterOperation.current;
    if (!request || !foreground() || saving || editor.status === 'loading' || editor.status === 'hidden') return;
    const target = request === 'read' && editor.status === 'ready'
      ? region.current?.querySelector<HTMLElement>('input[maxlength="64"]')
      : region.current?.querySelector<HTMLElement>('[data-profile-result]');
    if (!target) return;
    focusAfterOperation.current = null;
    target.focus();
  }, [editor, saving]);

  const dirty = editor.status === 'ready' && (Object.keys(editor.draft) as (keyof FriendsLocalProfileDetails)[])
    .some(key => editor.draft[key] !== editor.saved[key]);

  function change<K extends keyof FriendsLocalProfileDetails>(key: K, value: FriendsLocalProfileDetails[K]) {
    if (!pendingSave.current) setEditor(current => current.status === 'ready'
      ? { ...current, draft: { ...current.draft, [key]: value }, notice: undefined } : current);
  }

  async function save() {
    if (pendingSave.current || presenceRequest.current || editor.status !== 'ready' || !dirty || !foreground()) return;
    pendingSave.current = true;
    setSaving(true);
    const token = ++operation.current;
    try {
      const result = await set(profileId, editor.draft).catch(() => ({ status: 'unavailable' as const }));
      if (operation.current !== token || !foreground()) return;
      if (result.status === 'ready') {
        setEditor({ status: 'ready', saved: result.details, draft: result.details, notice: 'saved', presencePolicy: result.presencePolicy?.status });
      } else if (result.status === 'locked') {
        setEditor({ status: 'locked' });
      } else {
        setEditor({ ...editor, notice: result.status });
      }
    } finally {
      pendingSave.current = false;
      setSaving(false);
    }
  }

  async function refreshPresence() {
    if (presenceRequest.current || pendingSave.current || editor.status !== 'ready' || !editor.presencePolicy || !foreground()) return;
    const request = Symbol();
    const generation = operation.current;
    presenceRequest.current = request;
    setCheckingPresence(true);
    try {
      const result = await get(profileId).catch(() => ({ status: 'unavailable' as const }));
      if (presenceRequest.current !== request || operation.current !== generation || !foreground()) return;
      if (result.status === 'locked') {
        setAvatarFile(undefined);
        setEditor({ status: 'locked' });
      } else {
        setEditor(state => {
          if (state.status !== 'ready') return state;
          const matchesSaved = result.status === 'ready' && state.saved.presence === result.details.presence &&
            state.saved.shareLastActivity === result.details.shareLastActivity;
          return { ...state, presencePolicy: matchesSaved ? result.presencePolicy?.status : 'unavailable' };
        });
      }
    } finally {
      if (presenceRequest.current === request) {
        presenceRequest.current = null;
        setCheckingPresence(false);
      }
    }
  }

  function pickAvatar(file: File | undefined) {
    if (!file || pendingSave.current || !foreground()) return;
    if (editor.status === 'ready') {
      setAvatarFile(file);
    } else {
      // A native file picker can clear the prior protected view on window blur.
      // Open its newly selected file only once the current profile can be read again.
      pendingAvatar.current = file;
      void read();
    }
  }

  return <section ref={region} className="friends-profile-details form-fields" aria-labelledby={heading}>
    <h2 id={heading}>{t('Сведения и приватность Paw')}</h2>
    <p>{t('Эти настройки хранятся в защищённом хранилище на этом устройстве. Сохранение само по себе не отправляет сведения друзьям.')}</p>
    <input hidden type="file" ref={picker} accept="image/png,image/jpeg,image/webp" onChange={event => {
      pickAvatar(event.target.files?.[0]);
      event.target.value = '';
    }}/>
    {editor.status === 'ready' ? <form className="form-fields" onSubmit={event => {
      event.preventDefault();
      if (dirty) focusAfterOperation.current = 'save';
      void save();
    }}>
      <div className="member-profile-preview">
        <Avatar name={editor.draft.nickname || t('Личный профиль PawTalk')} image={editor.draft.avatar ?? undefined}/>
        <Button type="button" disabled={saving} onClick={() => picker.current?.click()}>{t('Изменить аватар')}</Button>
        {editor.draft.avatar && <Button type="button" disabled={saving} onClick={() => change('avatar', null)}>{t('Удалить аватар')}</Button>}
      </div>
      <label>{t('Имя в профиле Paw')}<input maxLength={64} autoComplete="off" disabled={saving}
        value={editor.draft.nickname} onChange={event => change('nickname', event.target.value)}/></label>
      <label>{t('О себе в Paw')}<textarea maxLength={512} rows={3} disabled={saving}
        value={editor.draft.bio} onChange={event => change('bio', event.target.value)}/></label>
      <label>{t('Текст статуса')}<input maxLength={96} autoComplete="off" disabled={saving}
        value={editor.draft.customStatus} onChange={event => change('customStatus', event.target.value)}/></label>
      <label>{t('Статус присутствия для себя')}<select value={editor.draft.presence} disabled={saving}
        onChange={event => change('presence', event.target.value as FriendsLocalProfileDetails['presence'])}>
        {Object.entries(presenceLabels).map(([value, label]) => <option key={value} value={value}>{t(label)}</option>)}
      </select></label>
      <Toggle label={t('Разрешить показ последней активности')} checked={editor.draft.shareLastActivity}
        onChange={value => change('shareLastActivity', value)} disabled={saving}/>
      {editor.presencePolicy && <div className="form-fields" aria-busy={checkingPresence || undefined}>
        <p role="status">{t(presencePolicyLabels[editor.presencePolicy])}</p>
        <div><Button type="button" aria-disabled={saving || checkingPresence || undefined} onClick={() => void refreshPresence()}>
          {t('Обновить статус подтверждения')}
        </Button></div>
      </div>}
      <Toggle label={t('Разрешить показ общих Community')} checked={editor.draft.showSharedCommunity}
        onChange={value => change('showSharedCommunity', value)} disabled={saving}/>
      <Button type="submit" variant="primary" disabled={saving || checkingPresence || !dirty}>
        {t(saving ? 'Сохраняем…' : 'Сохранить сведения Paw')}
      </Button>
      {editor.notice === 'saved' && <p data-profile-result tabIndex={-1} role="status">{t('Сведения Paw сохранены.')}</p>}
      {editor.notice === 'invalid' && <p data-profile-result tabIndex={-1} className="text-error" role="alert">{t('Проверьте текст профиля и повторите сохранение.')}</p>}
      {editor.notice === 'unavailable' && <p data-profile-result tabIndex={-1} className="text-error" role="alert">{t('Не удалось сохранить сведения Paw.')}</p>}
    </form> : <>
      {editor.status === 'loading' && <p role="status">{t('Загружаем сведения Paw…')}</p>}
      {editor.status === 'locked' && <p data-profile-result tabIndex={-1} role="status">{t('Хранилище заблокировано')}</p>}
      {editor.status === 'unavailable' && <p data-profile-result tabIndex={-1} role="status">{t('Сведения Paw недоступны.')}</p>}
      {editor.status !== 'loading' && <Button type="button" disabled={saving} onClick={() => {
        focusAfterOperation.current = 'read';
        void read();
      }}>
        {t(editor.status === 'hidden' ? 'Показать сведения Paw' : 'Повторить')}
      </Button>}
    </>}
    {editor.status === 'ready' && avatarFile && <AvatarEditor file={avatarFile} onClose={() => setAvatarFile(undefined)} onSave={avatar => {
      if (!foreground() || pendingSave.current) return false;
      change('avatar', avatar);
      return true;
    }}/>}
  </section>;
}
