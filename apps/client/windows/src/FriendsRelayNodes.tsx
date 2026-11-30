import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import { FriendsContactCardVerifier, sameRelayRoute, type FriendsRelayChoiceAccess } from './FriendsContactCardDialog';
import { t } from './i18n';
import { Button } from './ui/Button';

type ListRoutes = NonNullable<NonNullable<Window['desktop']>['listFriendsRelaySelections']>;
type Ready = Extract<FriendsRelaySelectionPage, { status: 'ready' }>;

export function FriendsRelayNodes({ list, inspect, choices, onClear, onBack }: {
  list: ListRoutes;
  inspect?: NonNullable<NonNullable<Window['desktop']>['inspectFriendsContactCard']>;
  choices?: FriendsRelayChoiceAccess;
  onClear(callback: () => void): () => void;
  onBack?(): void;
}) {
  const [page, setPage] = useState<Ready | null>(null);
  const [working, setWorking] = useState(false);
  const [failed, setFailed] = useState(false);
  const [showCard, setShowCard] = useState(false);
  const access = useRef<symbol | null>(null);
  const active = useRef<symbol | null>(null);
  const add = useRef<HTMLButtonElement>(null);
  const restoreAddFocus = useRef(false);

  const operate = useCallback(async (work: (mayDisplay: () => boolean) => Promise<void>) => {
    if (!access.current || active.current || document.hidden || !document.hasFocus()) return;
    const request = Symbol();
    active.current = request;
    const mayDisplay = () => active.current === request && !!access.current && !document.hidden && document.hasFocus();
    setWorking(true);
    setFailed(false);
    try {
      await work(mayDisplay);
    } catch {
      if (mayDisplay()) setFailed(true);
    } finally {
      if (active.current === request) {
        active.current = null;
        setWorking(false);
      }
    }
  }, []);

  const fetchPage = useCallback(async (cursor: string | null, mayDisplay: () => boolean) => {
    const result = await list(cursor).catch(() => ({ status: 'unavailable' as const }));
    if (!mayDisplay()) return;
    if (result.status !== 'ready') {
      setPage(null);
      throw new Error('Relay selections unavailable');
    }
    setPage(previous => {
      if (!previous || cursor === null) return result;
      const combined = new Map(previous.items.map(item => [item.peerProfileId, item]));
      for (const item of result.items) combined.set(item.peerProfileId, item);
      return { ...result, items: [...combined.values()] };
    });
  }, [list]);
  const refresh = useCallback(() => operate(mayDisplay => fetchPage(null, mayDisplay)), [operate, fetchPage]);

  useLayoutEffect(() => {
    function clear() {
      access.current = null;
      active.current = null;
      setPage(null);
      setWorking(false);
      setFailed(false);
      setShowCard(false);
      restoreAddFocus.current = false;
    }
    function focus() {
      if (document.hidden || !document.hasFocus() || access.current) return;
      access.current = Symbol();
      void refresh();
    }
    function visibility() { if (document.hidden) clear(); else focus(); }
    const off = onClear(clear);
    window.addEventListener('blur', clear);
    window.addEventListener('focus', focus);
    document.addEventListener('visibilitychange', visibility);
    focus();
    return () => {
      access.current = null;
      active.current = null;
      off();
      window.removeEventListener('blur', clear);
      window.removeEventListener('focus', focus);
      document.removeEventListener('visibilitychange', visibility);
    };
  }, [onClear, refresh]);

  useLayoutEffect(() => {
    if (showCard || working || !restoreAddFocus.current) return;
    restoreAddFocus.current = false;
    add.current?.focus();
  }, [showCard, working]);

  function revoke(row: FriendsRelaySelectionRow) {
    if (!choices) return;
    void operate(async mayDisplay => {
      const result = await choices.revoke(row.peerProfileId);
      if (!mayDisplay()) return;
      const choice = result.status === 'ready' && result.peerProfileId === row.peerProfileId && result.choices.length === 1
        ? result.choices[0] : undefined;
      if (!choice || !sameRelayRoute(choice.route, row.route)) {
        await fetchPage(null, mayDisplay);
        if (mayDisplay()) setFailed(true);
        return;
      }
      const outcome = await choices.apply(choice.token);
      if (!mayDisplay()) return;
      if (outcome.status === 'cancelled') return;
      if (outcome.status !== 'revoked' && outcome.status !== 'unchanged') throw new Error('Relay selection could not be revoked');
      await fetchPage(null, mayDisplay);
    });
  }

  const next = page?.nextCursor;
  return <div className="friends-relay-nodes" aria-busy={working || undefined}>
    <p>{t('Здесь показаны узлы, выбранные на этом устройстве для подтверждённых контактов. Доступность проверяется отдельно в диалоге.')}</p>
    <div className="modal-actions">
      {onBack && <Button type="button" onClick={onBack}>{t('Назад')}</Button>}
      <Button type="button" disabled={working || !access.current} onClick={() => void refresh()}>{t('Обновить')}</Button>
      {inspect && choices && <Button type="button" aria-haspopup="dialog" disabled={working || !access.current}
        onClick={event => { add.current = event.currentTarget; setShowCard(true); }}>{t('Добавить узел из карточки')}</Button>}
    </div>
    {working && !page && <p role="status">{t('Загружаем список…')}</p>}
    {failed && <p role="alert" className="text-error">{t('Не удалось обновить список узлов. Проверьте его ещё раз.')}</p>}
    {page?.items.length ? <table>
      <thead><tr><th scope="col">{t('Узел доставки')}</th><th scope="col">{t('Контакт')}</th>
        {choices && <th scope="col">{t('Действия')}</th>}</tr></thead>
      <tbody>{page.items.map(row => <tr key={row.peerProfileId}>
        <td><bdi>{row.route.origin}</bdi></td><td><bdi>{row.alias ?? row.peerProfileId}</bdi></td>
        {choices && <td><Button type="button" disabled={working} onClick={() => revoke(row)}>{t('Отключить для контакта')}</Button></td>}
      </tr>)}</tbody>
    </table> : page && next === null && <p role="status">{t('Для подтверждённых контактов пока не выбраны узлы.')}</p>}
    {next && <Button type="button" disabled={working} onClick={() => void operate(mayDisplay => fetchPage(next, mayDisplay))}>
      {t('Показать ещё')}
    </Button>}
    {showCard && inspect && choices && <FriendsContactCardVerifier inspect={inspect} relayChoices={choices} onClear={onClear}
      onClose={() => { restoreAddFocus.current = true; setShowCard(false); void refresh(); }}/>}
  </div>;
}
