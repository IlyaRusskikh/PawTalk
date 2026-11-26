import { useEffect, useLayoutEffect, useRef, useState, type Ref } from 'react';
import { t } from './i18n';
import { Button } from './ui/Button';

type ProfileState =
  | { status: 'loading' | 'missing' | 'creating' }
  | { status: 'load-error' | 'create-error'; storageUnavailable: boolean }
  | { status: 'ready'; profileId: string; focusId: boolean };

function storageUnavailable(error: unknown) {
  return error instanceof Error && error.message.includes('SECURE_STORAGE_UNAVAILABLE');
}

type FriendsProfileAccess = {
  load(): Promise<PublicFriendsIdentity | null>;
  create(): Promise<PublicFriendsIdentity>;
  copy?(profileId: string): Promise<void>;
};

export function getFriendsProfileAccess(): FriendsProfileAccess | null {
  const { getFriendsIdentity, createFriendsIdentity, copyChatText } = window.desktop ?? {};
  return typeof getFriendsIdentity === 'function' && typeof createFriendsIdentity === 'function'
    ? { load: getFriendsIdentity, create: createFriendsIdentity, copy: copyChatText }
    : null;
}

export function FriendsProfile({ load, create, copy, headingRef }: FriendsProfileAccess & {
  headingRef?: Ref<HTMLHeadingElement>;
}) {
  const [state, setState] = useState<ProfileState>({ status: 'loading' });
  const [attempt, setAttempt] = useState(0);
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copying' | 'copied' | 'error'>('idle');
  const createPending = useRef(false);
  const copyPending = useRef(false);
  const profileInput = useRef<HTMLInputElement>(null);

  useEffect(() => {
    let active = true;
    void load().then(identity => {
      if (!active) return;
      setState(identity
        ? { status: 'ready', profileId: identity.profileId, focusId: false }
        : { status: 'missing' });
    }, error => {
      if (active) setState({ status: 'load-error', storageUnavailable: storageUnavailable(error) });
    });
    return () => { active = false; };
  }, [load, attempt]);

  useLayoutEffect(() => {
    if (state.status === 'ready' && state.focusId) {
      profileInput.current?.focus();
      profileInput.current?.select();
    }
  }, [state]);

  async function createProfile(button: HTMLButtonElement) {
    if (createPending.current) return;
    createPending.current = true;
    setState({ status: 'creating' });
    try {
      const { profileId } = await create();
      setState({ status: 'ready', profileId, focusId: document.activeElement === button });
    } catch (error) {
      setState({ status: 'create-error', storageUnavailable: storageUnavailable(error) });
    } finally {
      createPending.current = false;
    }
  }

  async function copyProfile(profileId: string) {
    if (!copy || copyPending.current) return;
    copyPending.current = true;
    setCopyStatus('copying');
    try {
      await copy(profileId);
      setCopyStatus('copied');
    } catch {
      setCopyStatus('error');
    } finally {
      copyPending.current = false;
    }
  }

  return <section className="home-friends-profile" aria-labelledby="home-friends-title">
    <h2 id="home-friends-title" ref={headingRef} tabIndex={-1}>{t('Личный профиль PawTalk')}</h2>
    <div className="form-fields">
      {state.status === 'loading' && <p role="status">{t('Загружаем личный профиль…')}</p>}
      {(state.status === 'load-error' || state.status === 'create-error') &&
        <p className="text-error" role="alert">{state.storageUnavailable ? t('Защищённое хранилище недоступно.') :
          t(state.status === 'load-error' ? 'Не удалось загрузить личный профиль.' : 'Не удалось создать личный профиль.')}</p>}
      {state.status === 'load-error' && <Button type="button" onClick={() => {
        setState({ status: 'loading' });
        setAttempt(value => value + 1);
      }}>{t('Повторить')}</Button>}
      {(state.status === 'missing' || state.status === 'creating' || state.status === 'create-error') &&
        <Button type="button" aria-disabled={state.status === 'creating' || undefined}
          onClick={event => void createProfile(event.currentTarget)}>
          {t(state.status === 'creating' ? 'Создаём личный профиль…' : 'Создать личный профиль')}
        </Button>}
      {state.status === 'ready' && <>
        <label>
          {t('ID профиля')}
          <input ref={profileInput} value={state.profileId} readOnly
            onFocus={event => event.currentTarget.select()}/>
        </label>
        {copy && <Button type="button" aria-disabled={copyStatus === 'copying' || undefined}
          onClick={() => void copyProfile(state.profileId)}>
          {t('Скопировать ID профиля')}
        </Button>}
        {copyStatus === 'copied' && <p role="status">{t('Скопировано в буфер обмена.')}</p>}
        {copyStatus === 'error' && <p className="text-error" role="alert">
          {t('Не удалось скопировать. Выделите значение и нажмите Ctrl+C.')}
        </p>}
      </>}
    </div>
  </section>;
}
