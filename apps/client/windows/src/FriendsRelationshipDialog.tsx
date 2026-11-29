import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { t } from './i18n';
import { Modal } from './Modal';
import { Button } from './ui/Button';

export type FriendsRelationshipAccess = {
  get: NonNullable<NonNullable<Window['desktop']>['getFriendsRelationship']>;
  change: NonNullable<NonNullable<Window['desktop']>['changeFriendsRelationship']>;
};

export type RelationshipAction = Parameters<FriendsRelationshipAccess['change']>[1];

const titles = {
  remove: 'Удалить из друзей',
  block: 'Заблокировать контакт',
  unblock: 'Разблокировать контакт',
} as const;

const descriptions = {
  remove: 'Контакт будет удалён из списка друзей. История сообщений сохранится.',
  block: 'Контакт будет удалён из списка друзей и добавлен в заблокированные. История сообщений сохранится.',
  unblock: 'Контакт будет удалён из списка заблокированных. Чтобы снова стать друзьями, потребуется новый запрос.',
} as const;

type State =
  | { status: 'loading' | 'saving' | 'error' }
  | { status: 'ready'; token: string };

export function FriendsRelationshipDialog({ peerId, action, get, change, onClear, onDismiss, onSuccess }: FriendsRelationshipAccess & {
  peerId: string;
  action: RelationshipAction;
  onClear(callback: () => void): () => void;
  onDismiss(restoreFocus: boolean): void;
  onSuccess(): void;
}) {
  const [state, setState] = useState<State>({ status: 'loading' });
  const active = useRef(false);
  const pending = useRef(false);
  const generation = useRef(0);
  const dismiss = useRef(onDismiss);
  useLayoutEffect(() => { dismiss.current = onDismiss; }, [onDismiss]);

  function isCurrent(current: number) {
    return active.current && generation.current === current && !document.hidden && document.hasFocus();
  }

  useLayoutEffect(() => {
    active.current = true;
    function clear() {
      generation.current++;
      active.current = false;
      dismiss.current(false);
    }
    function visibilityChanged() {
      if (document.hidden) clear();
    }
    const unsubscribe = onClear(clear);
    window.addEventListener('blur', clear);
    document.addEventListener('visibilitychange', visibilityChanged);
    return () => {
      active.current = false;
      generation.current++;
      unsubscribe();
      window.removeEventListener('blur', clear);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [onClear]);

  async function load() {
    if (pending.current || !isCurrent(generation.current)) return;
    const current = ++generation.current;
    pending.current = true;
    setState({ status: 'loading' });
    try {
      const result = await get(peerId);
      if (!isCurrent(current)) return;
      if (result.status === 'locked' || result.status === 'identity-required') onDismiss(false);
      else setState(result.status === 'ready' && result.relationship === (action === 'unblock' ? 'blocked' : 'friends')
        ? { status: 'ready', token: result.token } : { status: 'error' });
    } catch {
      if (isCurrent(current)) setState({ status: 'error' });
    } finally {
      pending.current = false;
    }
  }

  useEffect(() => {
    const current = generation.current;
    queueMicrotask(() => { if (current === generation.current) void load(); });
  }, []);

  async function confirm() {
    if (state.status !== 'ready' || pending.current || !isCurrent(generation.current)) return;
    const current = ++generation.current;
    pending.current = true;
    setState({ status: 'saving' });
    try {
      const result = await change(peerId, action, state.token);
      if (!isCurrent(current)) return;
      if (result.status === 'updated') onSuccess();
      else if (result.status === 'locked' || result.status === 'identity-required') onDismiss(false);
      else setState({ status: 'error' });
    } catch {
      if (isCurrent(current)) setState({ status: 'error' });
    } finally {
      pending.current = false;
    }
  }

  const cancel = () => { if (state.status !== 'saving') onDismiss(true); };
  return <Modal title={t(titles[action])} className="friends-relationship-dialog" onClose={cancel}
    error={state.status === 'error' ? t('Не удалось изменить состояние контакта.') : undefined}>
    <p>{t(descriptions[action])}</p>
    {state.status === 'loading' && <p role="status">{t('Проверяем состояние контакта…')}</p>}
    {state.status === 'saving' && <p role="status">{t('Сохраняем…')}</p>}
    <div className="modal-actions">
      <Button autoFocus type="button" disabled={state.status === 'saving'} onClick={cancel}>{t('Отмена')}</Button>
      {state.status === 'error'
        ? <Button type="button" onClick={() => void load()}>{t('Повторить')}</Button>
        : <Button type="button" variant={action === 'unblock' ? 'primary' : 'danger'}
          disabled={state.status !== 'ready'} onClick={() => void confirm()}>{t('Подтвердить')}</Button>}
    </div>
  </Modal>;
}
