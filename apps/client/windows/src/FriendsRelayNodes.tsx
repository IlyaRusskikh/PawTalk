import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { FriendsContactCardVerifier, sameRelayRoute, type FriendsRelayChoiceAccess } from './FriendsContactCardDialog';
import { Toggle } from './Controls';
import { t } from './i18n';
import { Modal } from './Modal';
import { Button } from './ui/Button';
import { FriendsRelayInvitationDialog, type FriendsRelayInvitationAccess } from './FriendsRelayInvitationDialog';
import { FriendsRelayCandidateDialog, type FriendsRelayCandidateAccess } from './FriendsRelayCandidateDialog';

type ListRoutes = NonNullable<NonNullable<Window['desktop']>['listFriendsRelaySelections']>;
type ProbeRoute = NonNullable<NonNullable<Window['desktop']>['probeFriendsRelaySelection']>;
type Desktop = NonNullable<Window['desktop']>;
type CopyReport = NonNullable<Desktop['copyFriendsRelayReport']>;
export type FriendsRelayDenylistAccess = { read: NonNullable<Desktop['readFriendsRelayDenylist']>;
  change: NonNullable<Desktop['changeFriendsRelayDenylist']>; setAutoAdd?: Desktop['setFriendsRelayAutoAdd'] };
export type FriendsCommunityHostPinAccess = {
  read: NonNullable<Desktop['readFriendsCommonCommunityHostPin']>;
  install: NonNullable<Desktop['installFriendsCommonCommunityHostPin']>;
  available?: NonNullable<Desktop['readFriendsCommonCommunityAvailability']>;
  activate?: NonNullable<Desktop['activateFriendsCommonCommunity']>;
  revoke?: NonNullable<Desktop['revokeFriendsCommonCommunity']>;
  card?: NonNullable<Desktop['readFriendsCommonCommunityCard']>;
};
type Ready = Extract<FriendsRelaySelectionPage, { status: 'ready' }>;
type Probe = { row: FriendsRelaySelectionRow; result: FriendsRelaySelectionProbeResult; expiresAt: number; retryAtExpiry: boolean };
const probeFreshnessMs = 60_000;

function nodeKey({ origin, relayId, generationId, tlsFingerprint }: Ready['items'][number]['route']) {
  return JSON.stringify([origin, relayId, generationId, tlsFingerprint]);
}

function retainedProbes(previous: Map<string, Probe>, page: Ready, replace: boolean) {
  const updated = new Map(replace ? undefined : previous);
  for (const { peerProfileId, route, blocked } of page.items) {
    const observation = previous.get(peerProfileId);
    if (!blocked && observation && sameRelayRoute(observation.row.route, route)) updated.set(peerProfileId, observation);
    else updated.delete(peerProfileId);
  }
  return updated;
}

export function FriendsRelayNodes({ list, inspect, choices, probe, denylist, copyReport, invitation, candidates, hostPin, onClear, onBack }: {
  list: ListRoutes;
  inspect?: NonNullable<NonNullable<Window['desktop']>['inspectFriendsContactCard']>;
  choices?: FriendsRelayChoiceAccess;
  probe?: ProbeRoute;
  denylist?: FriendsRelayDenylistAccess;
  copyReport?: CopyReport;
  invitation?: FriendsRelayInvitationAccess;
  candidates?: FriendsRelayCandidateAccess;
  hostPin?: FriendsCommunityHostPinAccess;
  onClear(callback: () => void): () => void;
  onBack?(): void;
}) {
  const [page, setPage] = useState<Ready | null>(null);
  const [working, setWorking] = useState(false);
  const [failed, setFailed] = useState(false);
  const [showCard, setShowCard] = useState(false);
  const [showInvitation, setShowInvitation] = useState(false);
  const [report, setReport] = useState<{ row: FriendsRelaySelectionRow; trigger: HTMLButtonElement }>();
  const [candidateDialog, setCandidateDialog] = useState<{ row: FriendsRelaySelectionRow; trigger: HTMLButtonElement }>();
  const [hostPinDialog, setHostPinDialog] = useState<{ row: FriendsRelaySelectionRow; trigger: HTMLButtonElement }>();
  const [pendingRevocation, setPendingRevocation] = useState<{ row: FriendsRelaySelectionRow; trigger: HTMLButtonElement }>();
  const [observations, setObservations] = useState(() => new Map<string, Probe>());
  const [checking, setChecking] = useState<string>();
  const [deniedRelayIds, setDeniedRelayIds] = useState<string[]>();
  const [autoAdd, setAutoAdd] = useState<boolean>();
  const [autoAddFailed, setAutoAddFailed] = useState(false);
  const access = useRef<symbol | null>(null);
  const active = useRef<symbol | null>(null);
  const add = useRef<HTMLButtonElement>(null);
  const inviteTrigger = useRef<HTMLButtonElement>(null);
  const restoreInviteFocus = useRef(false);
  const restoreAddFocus = useRef(false);
  const restoreReportFocus = useRef<HTMLButtonElement>(null);
  const restoreCandidateFocus = useRef<HTMLButtonElement>(null);
  const restoreHostPinFocus = useRef<HTMLButtonElement>(null);
  const readDenylist = denylist?.read;
  const overview = useRef<HTMLDivElement>(null);
  const focusAfterOperation = useRef<HTMLElement | null>(null);
  const restoreRevocationFocus = useRef<HTMLButtonElement | null>(null);
  const seenCursors = useRef(new Set<string>());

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
        setChecking(undefined);
        setWorking(false);
      }
    }
  }, []);

  const fetchPage = useCallback(async (cursor: string | null, mayDisplay: () => boolean) => {
    const result = await list(cursor).catch(() => ({ status: 'unavailable' as const }));
    if (!mayDisplay()) return;
    if (result.status !== 'ready' || (result.nextCursor !== null &&
        (!result.nextCursor || result.nextCursor === cursor || seenCursors.current.has(result.nextCursor)))) {
      if (cursor === null) {
        setPage(null);
        setDeniedRelayIds(undefined);
        setAutoAdd(undefined);
        setObservations(new Map());
        seenCursors.current.clear();
      }
      throw new Error('Relay selections unavailable');
    }
    if (cursor === null) seenCursors.current.clear();
    if (result.nextCursor !== null) seenCursors.current.add(result.nextCursor);
    setObservations(previous => retainedProbes(previous, result, cursor === null));
    setPage(previous => {
      if (!previous || cursor === null) return result;
      const combined = new Map(previous.items.map(item => [item.peerProfileId, item]));
      for (const item of result.items) combined.set(item.peerProfileId, item);
      return { ...result, items: [...combined.values()] };
    });
    if (cursor === null && readDenylist) {
      const policy = await readDenylist().catch(() => ({ status: 'unavailable' as const }));
      if (!mayDisplay()) return;
      setDeniedRelayIds(policy.status === 'ready' ? policy.relayIds : undefined);
      setAutoAdd(policy.status === 'ready' ? policy.autoAdd : undefined);
      if (policy.status !== 'ready') throw new Error('Relay denylist unavailable');
    }
  }, [list, readDenylist]);
  const refresh = useCallback(() => operate(mayDisplay => fetchPage(null, mayDisplay)), [operate, fetchPage]);

  useLayoutEffect(() => {
    function clear() {
      access.current = null;
      active.current = null;
      focusAfterOperation.current = null;
      restoreRevocationFocus.current = null;
      setPage(null);
      setWorking(false);
      setFailed(false);
      setShowCard(false);
      setShowInvitation(false);
      restoreInviteFocus.current = false;
      setReport(undefined);
      setCandidateDialog(undefined);
      setHostPinDialog(undefined);
      setPendingRevocation(undefined);
      setObservations(new Map());
      setChecking(undefined);
      setDeniedRelayIds(undefined);
      setAutoAdd(undefined);
      setAutoAddFailed(false);
      seenCursors.current.clear();
      restoreAddFocus.current = false;
      restoreReportFocus.current = null;
      restoreCandidateFocus.current = null;
      restoreHostPinFocus.current = null;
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
    const origin = focusAfterOperation.current;
    if (!origin || working || !access.current || document.hidden || !document.hasFocus()) return;
    focusAfterOperation.current = null;
    (origin.isConnected && !origin.matches(':disabled') ? origin : overview.current)?.focus();
  }, [working, page, failed]);

  useLayoutEffect(() => {
    if (showCard || working || !restoreAddFocus.current) return;
    restoreAddFocus.current = false;
    add.current?.focus();
  }, [showCard, working]);

  useLayoutEffect(() => {
    if (report || !restoreReportFocus.current) return;
    restoreReportFocus.current.focus();
    restoreReportFocus.current = null;
  }, [report]);

  useLayoutEffect(() => {
    if (candidateDialog || !restoreCandidateFocus.current) return;
    if (!document.hidden && document.hasFocus()) restoreCandidateFocus.current.focus();
    restoreCandidateFocus.current = null;
  }, [candidateDialog]);

  useLayoutEffect(() => {
    if (hostPinDialog || !restoreHostPinFocus.current) return;
    if (!document.hidden && document.hasFocus()) restoreHostPinFocus.current.focus();
    restoreHostPinFocus.current = null;
  }, [hostPinDialog]);

  useLayoutEffect(() => {
    if (candidateDialog && (!candidates || autoAdd === false || !page?.items.some(row => row.peerProfileId === candidateDialog.row.peerProfileId &&
        !row.blocked && sameRelayRoute(row.route, candidateDialog.row.route)))) setCandidateDialog(undefined);
  }, [autoAdd, candidateDialog, candidates, page]);

  useLayoutEffect(() => {
    if (hostPinDialog && (!hostPin || !page?.items.some(row => row.peerProfileId === hostPinDialog.row.peerProfileId &&
        !row.blocked && sameRelayRoute(row.route, hostPinDialog.row.route)))) setHostPinDialog(undefined);
  }, [hostPinDialog, hostPin, page]);

  useLayoutEffect(() => {
    if (showInvitation || !restoreInviteFocus.current) return;
    restoreInviteFocus.current = false;
    if (!document.hidden && document.hasFocus()) inviteTrigger.current?.focus();
  }, [showInvitation]);

  useLayoutEffect(() => {
    if (pendingRevocation && !page?.items.some(row => row.peerProfileId === pendingRevocation.row.peerProfileId &&
        sameRelayRoute(row.route, pendingRevocation.row.route))) {
      restoreRevocationFocus.current = pendingRevocation.trigger;
      setPendingRevocation(undefined);
    }
  }, [page, pendingRevocation]);

  useEffect(() => {
    if (pendingRevocation || !restoreRevocationFocus.current) return;
    const trigger = restoreRevocationFocus.current;
    restoreRevocationFocus.current = null;
    if (!document.hidden && document.hasFocus()) (trigger.isConnected ? trigger : overview.current)?.focus();
  }, [pendingRevocation]);

  function closeRevocation() {
    restoreRevocationFocus.current = pendingRevocation?.trigger ?? null;
    setPendingRevocation(undefined);
  }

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

  const measureRoute = useCallback(async (row: FriendsRelaySelectionRow, mayDisplay: () => boolean, mayScheduleRetry = true) => {
    if (!probe || row.blocked || !mayDisplay()) return false;
    setChecking(row.peerProfileId);
    const result = await probe(row.peerProfileId, row.route).catch(() => ({ status: 'unavailable' as const }));
    if (!mayDisplay()) return false;
    setObservations(previous => {
      const next = new Map(previous);
      if (result.status === 'locked') next.delete(row.peerProfileId);
      else next.set(row.peerProfileId, { row, result, expiresAt: performance.now() + probeFreshnessMs,
        retryAtExpiry: mayScheduleRetry && result.status === 'ready' && result.availability === 'unavailable' &&
          result.issue === 'relay-unavailable' });
      return next;
    });
    return result.status !== 'locked';
  }, [probe]);

  useLayoutEffect(() => {
    const currentAccess = access.current;
    if (!currentAccess || !observations.size) return;
    const deadline = Math.min(...Array.from(observations.values(), observation => observation.expiresAt));
    const timer = window.setTimeout(() => {
      const now = performance.now();
      const expired = [...observations.values()].filter(observation => observation.expiresAt <= now);
      setObservations(previous => new Map([...previous].filter(([, observation]) => observation.expiresAt > now)));
      if (access.current !== currentAccess || showCard || showInvitation || report || candidateDialog || hostPinDialog) return;
      const retries = expired.filter(observation => observation.retryAtExpiry && page?.items.some(row =>
        !row.blocked && row.peerProfileId === observation.row.peerProfileId && sameRelayRoute(row.route, observation.row.route)));
      if (retries.length) void operate(async mayDisplay => {
        for (const { row } of retries) {
          if (!await measureRoute(row, mayDisplay, false)) break;
        }
      });
    }, Math.max(0, Math.ceil(deadline - performance.now())));
    return () => window.clearTimeout(timer);
  }, [observations, page, showCard, showInvitation, report, candidateDialog, hostPinDialog, operate, measureRoute]);

  function checkRoute(row: FriendsRelaySelectionRow) {
    void operate(async mayDisplay => { await measureRoute(row, mayDisplay); });
  }

  function checkVisibleRoutes() {
    const selected = (page?.items ?? []).filter(row => !row.blocked);
    void operate(async mayDisplay => {
      for (const row of selected) {
        if (!await measureRoute(row, mayDisplay)) break;
      }
    });
  }

  function updateDenylist(input: Parameters<FriendsRelayDenylistAccess['change']>[0]) {
    if (!denylist || !deniedRelayIds) return;
    void operate(async mayDisplay => {
      const result = await denylist.change(input);
      if (!mayDisplay()) return;
      if (result.status !== 'updated' && result.status !== 'unchanged') throw new Error('Could not update Relay denylist');
      await fetchPage(null, mayDisplay);
    });
  }

  function updateAutoAdd(enabled: boolean) {
    const write = denylist?.setAutoAdd;
    if (!write) return;
    void operate(async mayDisplay => {
      setAutoAddFailed(false);
      const result = await write(enabled).catch(() => ({ status: 'unavailable' as const }));
      if (!mayDisplay()) return;
      if (result.status === 'unavailable') setAutoAddFailed(true);
      else setAutoAdd(enabled);
    });
  }

  const next = page?.nextCursor;
  const rows = page?.items ?? [];
  const now = performance.now();
  const measured = rows.map(row => {
    const observation = observations.get(row.peerProfileId);
    const result = observation && observation.expiresAt > now && sameRelayRoute(observation.row.route, row.route)
      ? observation.result : undefined;
    return { row, result, availability: row.blocked ? 'unavailable' : routeAvailability(result) };
  });
  const enabled = measured.filter(item => !item.row.blocked);
  const selectedNodes = new Set(enabled.map(item => nodeKey(item.row.route))).size;
  const reachableNodes = new Set(enabled.filter(item => item.availability === 'reachable').map(item => nodeKey(item.row.route))).size;
  const uncheckedRoutes = enabled.some(item => item.availability === 'unverified');
  const allUnavailable = enabled.length > 0 && enabled.every(item => item.availability === 'unavailable');
  const countLabel = t('{0} из {1} выбранных узлов доступны по последним проверкам маршрутов', reachableNodes, selectedNodes);
  return <div className="friends-relay-nodes" aria-busy={working || undefined}>
    <div ref={overview} className="friends-relay-overview" tabIndex={-1} role="group" aria-label={t('Узлы')}>
      <p>{t('Здесь показаны узлы, выбранные на этом устройстве для подтверждённых контактов.')}</p>
      {next === null && <output className="friends-relay-count" aria-label={countLabel} title={countLabel}>
        {reachableNodes}/{selectedNodes}
      </output>}
      {next && <small>{t('Показана часть выбранных маршрутов.')}</small>}
    </div>
    {denylist?.setAutoAdd && autoAdd !== undefined && <Toggle label={t('Автоматически добавлять Relay для друзей')}
      checked={autoAdd} onChange={updateAutoAdd} disabled={working}/>}
    {autoAddFailed && <p role="alert" className="text-error">{t('Не удалось сохранить настройку выбора Relay.')}</p>}
    <div className="modal-actions">
      {onBack && <Button type="button" onClick={onBack}>{t('Назад')}</Button>}
      <Button type="button" disabled={working || !access.current} onClick={event => {
        focusAfterOperation.current = event.currentTarget;
        void refresh();
      }}>{t('Обновить')}</Button>
      {probe && <Button type="button" disabled={!access.current || enabled.length === 0} aria-disabled={working || undefined}
        onClick={checkVisibleRoutes}>{t('Проверить показанные маршруты')}</Button>}
      {inspect && choices && <Button type="button" aria-haspopup="dialog" disabled={working || !access.current}
        onClick={event => { add.current = event.currentTarget; setShowCard(true); }}>{t('Добавить узел из карточки')}</Button>}
      {invitation && <Button type="button" aria-haspopup="dialog" disabled={working || !access.current}
        onClick={event => { inviteTrigger.current = event.currentTarget; setShowInvitation(true); }}>{t('Ввести приглашение Relay')}</Button>}
    </div>
    {working && !page && <p role="status">{t('Загружаем список…')}</p>}
    {failed && <p role="alert" className="text-error">{t(page?.nextCursor
      ? 'Не удалось загрузить остальные узлы. Показанные маршруты сохранены; повторите загрузку.'
      : 'Не удалось обновить список узлов. Проверьте его ещё раз.')}</p>}
    {next === null && enabled.length > 0 && reachableNodes === 0 && uncheckedRoutes &&
      <p role="status" className="friends-relay-unverified">
        {t('Доступность выбранных маршрутов ещё не подтверждена. Проверьте их состояние и разрешения; переписка и черновики сохраняются.')}
      </p>}
    {next === null && allUnavailable && <p role="status" className="friends-relay-warning">
      {t('Последние проверки не подтвердили ни одного выбранного маршрута. Проверьте связь ещё раз или добавьте узел из новой карточки.')}
    </p>}
    {rows.length ? <table>
      <thead><tr><th scope="col">{t('Доступность Relay')}</th><th scope="col">{t('Узел доставки')}</th>
        <th scope="col">{t('Контакт')}</th>
        {(probe || choices || denylist || copyReport || candidates || hostPin) && <th scope="col">{t('Действия')}</th>}</tr></thead>
      <tbody>{measured.map(({ row, result, availability }) =>
        <tr key={row.peerProfileId}>
          <td><span role="status" className="friends-relay-availability" data-availability={availability}>
            {row.blocked ? t('Заблокирован на этом устройстве') : probe ? probeLabel(result, checking === row.peerProfileId) : t('Проверка недоступна')}
          </span></td>
          <td><bdi>{row.route.origin}</bdi></td><td><bdi>{row.alias ?? row.peerProfileId}</bdi></td>
          {(probe || choices || denylist || copyReport || candidates || hostPin) && <td><div className="friends-relay-node-actions">
            {probe && !row.blocked && <Button type="button" aria-disabled={working || undefined} onClick={() => checkRoute(row)}>
              {t('Проверить связь')}
            </Button>}
            {choices && <Button type="button" aria-haspopup="dialog" disabled={working} onClick={event => {
              setPendingRevocation({ row, trigger: event.currentTarget });
            }}>{t('Отключить для контакта')}</Button>}
            {denylist && !row.blocked && <Button type="button" disabled={working || !deniedRelayIds}
              onClick={event => {
                focusAfterOperation.current = event.currentTarget;
                updateDenylist({ relayId: row.route.relayId, peerProfileId: row.peerProfileId, denied: true });
              }}>{t('Заблокировать Relay')}</Button>}
            {copyReport && <Button type="button" aria-haspopup="dialog" disabled={working}
              onClick={event => setReport({ row, trigger: event.currentTarget })}>{t('Подготовить жалобу')}</Button>}
            {candidates && autoAdd !== false && !row.blocked && <Button type="button" aria-haspopup="dialog" disabled={working}
              onClick={event => setCandidateDialog({ row, trigger: event.currentTarget })}>{t('Предложения Relay')}</Button>}
            {hostPin && !row.blocked && <Button type="button" aria-haspopup="dialog" disabled={working}
              onClick={event => setHostPinDialog({ row, trigger: event.currentTarget })}>{t('Подтвердить ключ общих Community')}</Button>}
          </div></td>}
        </tr>)}</tbody>
    </table> : page && next === null && <p role="status">{t('Для подтверждённых контактов пока не выбраны узлы.')}</p>}
    {next && <Button type="button" disabled={working} onClick={() => void operate(mayDisplay => fetchPage(next, mayDisplay))}>
      {t('Показать ещё')}
    </Button>}
    {!!deniedRelayIds?.length && <section aria-label={t('Заблокированные Relay')}>
      <h3>{t('Заблокированные Relay')}</h3>
      <ul>{deniedRelayIds.map(relayId => <li key={relayId}>
        <bdi title={relayId}>{rows.find(({ route }) => route.relayId === relayId)?.route.origin ?? relayId}</bdi>{' '}
        <Button type="button" disabled={working} onClick={event => {
          focusAfterOperation.current = event.currentTarget;
          updateDenylist({ relayId, denied: false });
        }}>{t('Разблокировать Relay')}</Button>
      </li>)}</ul>
    </section>}
    {pendingRevocation && <Modal title={t('Отключить узел для контакта?')} onClose={closeRevocation}
      footer={<div className="modal-actions">
        <Button type="button" onClick={closeRevocation}>{t('Оставить узел')}</Button>
        <Button type="button" variant="primary" onClick={() => {
          const { row, trigger } = pendingRevocation;
          setPendingRevocation(undefined);
          focusAfterOperation.current = trigger;
          revoke(row);
        }}>{t('Отключить узел')}</Button>
      </div>}>
      <p>{t('Текущий выбор узла для этого контакта будет снят. Переписка, черновики и уже полученные подтверждения сохранятся.')}</p>
      <p><bdi>{pendingRevocation.row.alias ?? pendingRevocation.row.peerProfileId}</bdi>{' · '}<bdi>{pendingRevocation.row.route.origin}</bdi></p>
    </Modal>}
    {showCard && inspect && choices && <FriendsContactCardVerifier inspect={inspect} relayChoices={choices} onClear={onClear}
      onClose={() => { restoreAddFocus.current = true; setShowCard(false); void refresh(); }}/>}
    {showInvitation && invitation && <FriendsRelayInvitationDialog access={invitation} onClear={onClear}
      onClose={() => { restoreInviteFocus.current = true; setShowInvitation(false); }}/>}
    {report && copyReport && <RelayReportDialog row={report.row} copy={copyReport} onClose={() => {
      restoreReportFocus.current = report.trigger;
      setReport(undefined);
    }}/>}
    {candidateDialog && candidates && <FriendsRelayCandidateDialog peer={candidateDialog.row} {...candidates} onClose={() => {
      restoreCandidateFocus.current = candidateDialog.trigger;
      setCandidateDialog(undefined);
    }}/>}
    {hostPinDialog && hostPin && <CommunityHostPinDialog row={hostPinDialog.row} access={hostPin} onClose={() => {
      restoreHostPinFocus.current = hostPinDialog.trigger;
      setHostPinDialog(undefined);
    }}/>}
  </div>;
}

function CommunityHostPinDialog({ row, access, onClose }: {
  row: FriendsRelaySelectionRow; access: FriendsCommunityHostPinAccess; onClose(): void;
}) {
  const [bundle, setBundle] = useState('');
  const [fingerprint, setFingerprint] = useState('');
  const [status, setStatus] = useState<'idle' | 'working' | 'installed' | 'unavailable'>('idle');
  const [pinned, setPinned] = useState<string | null>();
  const [disclosure, setDisclosure] = useState<'idle' | 'working' | 'waiting' | 'unavailable'>('idle');
  const [card, setCard] = useState<{ serverId: string; expiresAtMs: number }>();
  const [revoked, setRevoked] = useState(false);
  const [stockAvailable, setStockAvailable] = useState(false);
  useEffect(() => {
    let current = true;
    if (access.available && access.activate && access.revoke && access.card) {
      void access.available().then(result => {
        if (current) setStockAvailable(result.status === 'ready');
      }).catch(() => { if (current) setStockAvailable(false); });
    }
    return () => { current = false; };
  }, [access.available, access.activate, access.revoke, access.card]);
  useEffect(() => {
    if (!card) return;
    const clear = () => setCard(undefined);
    const timer = window.setTimeout(clear, Math.max(0, card.expiresAtMs - Date.now()));
    window.addEventListener('blur', clear);
    document.addEventListener('visibilitychange', clear);
    return () => { window.clearTimeout(timer); window.removeEventListener('blur', clear);
      document.removeEventListener('visibilitychange', clear); };
  }, [card]);
  async function inspect() {
    if (!bundle.trim() || !document.hasFocus() || document.hidden) return;
    setStatus('working');
    const result = await access.read(row.peerProfileId, bundle).catch(() => ({ status: 'unavailable' as const }));
    if (document.hidden || !document.hasFocus()) return;
    setPinned(result.status === 'ready' ? result.issuerKeyId : undefined);
    setStatus(result.status === 'ready' ? 'idle' : 'unavailable');
  }
  async function install() {
    if (!bundle.trim() || !fingerprint.trim() || !document.hasFocus() || document.hidden) return;
    setStatus('working');
    const result = await access.install(row.peerProfileId, bundle, fingerprint.trim())
      .catch(() => ({ status: 'unavailable' as const }));
    if (document.hidden || !document.hasFocus()) return;
    setPinned(result.status === 'ready' ? result.issuerKeyId : undefined);
    setStatus(result.status === 'ready' ? 'installed' : 'unavailable');
  }
  async function activate() {
    if (!access.activate || !pinned || !bundle.trim() || disclosure === 'working' ||
        !document.hasFocus() || document.hidden) return;
    setCard(undefined);
    setRevoked(false);
    setDisclosure('working');
    const result = await access.activate(row.peerProfileId, bundle).catch(() => ({ status: 'unavailable' as const }));
    if (document.hidden || !document.hasFocus()) { setDisclosure('idle'); return; }
    setDisclosure(result.status === 'waiting-peer' || result.status === 'waiting' ? 'waiting' : 'unavailable');
  }
  async function inspectCard() {
    if (!access.card || !pinned || !bundle.trim() || disclosure === 'working' ||
        !document.hasFocus() || document.hidden) return;
    setCard(undefined);
    setDisclosure('working');
    const result = await access.card(row.peerProfileId, bundle).catch(() => ({ status: 'unavailable' as const }));
    if (document.hidden || !document.hasFocus()) { setDisclosure('idle'); return; }
    if (result.status === 'ready' && result.expiresAtMs > Date.now()) {
      setCard({ serverId: result.serverId, expiresAtMs: result.expiresAtMs });
      setDisclosure('idle');
    } else setDisclosure('waiting');
  }
  async function revoke() {
    if (!access.revoke || !pinned || !bundle.trim() || disclosure === 'working' ||
        !document.hasFocus() || document.hidden) return;
    setCard(undefined);
    setDisclosure('working');
    const result = await access.revoke(row.peerProfileId, bundle).catch(() => ({ status: 'unavailable' as const }));
    if (document.hidden || !document.hasFocus()) { setDisclosure('idle'); return; }
    setRevoked(['revoked', 'local-revoked'].includes(result.status));
    setDisclosure(result.status === 'revoked' ? 'idle' : result.status === 'local-revoked' ? 'waiting' : 'unavailable');
  }
  return <Modal title={t('Ключ Host для общих Community')} onClose={onClose}
    error={status === 'unavailable' ? t('Не удалось подтвердить ключ. Проверьте маршрут и отпечаток у оператора.') : undefined}>
    <p>{t('Получите пакет ключа и его отпечаток у оператора Manager по независимому каналу. Введите отпечаток вручную.')}</p>
    <p><bdi>{row.route.origin}</bdi></p>
    <div className="form-fields">
      <label>{t('Пакет публичного ключа Manager')}
        <textarea autoFocus rows={5} maxLength={8192} value={bundle} disabled={status === 'working' || status === 'installed'}
          onChange={event => { setBundle(event.currentTarget.value); setPinned(undefined); setCard(undefined); setRevoked(false);
            setDisclosure('idle'); setStatus('idle'); }}/>
      </label>
      <label>{t('Отпечаток ключа, подтверждённый у оператора')}
        <input type="text" autoComplete="off" spellCheck={false} maxLength={64} value={fingerprint}
          disabled={status === 'working' || status === 'installed'}
          onChange={event => { setFingerprint(event.currentTarget.value); setStatus('idle'); }}/>
      </label>
    </div>
    {pinned && <p role="status">{t('Сохранённый отпечаток')}: <bdi>{pinned}</bdi></p>}
    {status === 'installed' && <p role="status">{t('Ключ подтверждён на этом устройстве.')}</p>}
    {access.activate && access.card && pinned && <>
      <p>{t('Показ общих Community требует отдельного согласия каждого участника и свежего подтверждения сервера.')}</p>
      {disclosure === 'waiting' && !revoked && <p role="status">{t('Ожидаем подтверждения другого устройства или проверки сервера.')}</p>}
      {disclosure === 'unavailable' && <p role="status">{t('Не удалось подтвердить общую Community. Проверьте согласия и маршрут.')}</p>}
      {revoked && <p role="status">{t('Показ общих Community отключён на этом устройстве. Серверный отзыв может ожидать подключения.')}</p>}
      {card && <p role="status">{t('Подтверждена общая Community')}: <bdi>{card.serverId}</bdi></p>}
    </>}
    <div className="modal-actions">
      <Button type="button" onClick={onClose}>{t('Закрыть')}</Button>
      <Button type="button" disabled={!bundle.trim() || status === 'working'} onClick={() => void inspect()}>{t('Проверить сохранённый ключ')}</Button>
      <Button type="button" variant="primary" disabled={!bundle.trim() || !fingerprint.trim() || status === 'working' || status === 'installed'}
        onClick={() => void install()}>{t('Подтвердить ключ')}</Button>
      {stockAvailable && access.activate && pinned && <Button type="button" disabled={disclosure === 'working'}
        onClick={() => void activate()}>{t('Разрешить показ общих Community')}</Button>}
      {stockAvailable && access.revoke && pinned && <Button type="button" disabled={disclosure === 'working'}
        onClick={() => void revoke()}>{t('Отозвать показ общих Community')}</Button>}
      {stockAvailable && access.card && pinned && <Button type="button" disabled={disclosure === 'working'}
        onClick={() => void inspectCard()}>{t('Проверить общую Community')}</Button>}
    </div>
  </Modal>;
}

function RelayReportDialog({ row, copy, onClose }: { row: FriendsRelaySelectionRow; copy: CopyReport; onClose(): void }) {
  const [details, setDetails] = useState('');
  const [includePeerProfileId, setIncludePeerProfileId] = useState(false);
  const [status, setStatus] = useState<'idle' | 'copying' | 'copied' | 'unavailable'>('idle');
  const { peerProfileId, route } = row;

  async function copySelection() {
    if (status === 'copying' || !details.trim() || document.hidden || !document.hasFocus()) return;
    setStatus('copying');
    const result = await copy({ peerProfileId, route, includePeerProfileId, details }).catch(() => ({ status: 'unavailable' as const }));
    setStatus(result.status);
  }

  return <Modal title={t('Жалоба оператору Relay')} className="friends-relay-report-dialog" onClose={onClose}
    error={status === 'unavailable' ? t('Не удалось скопировать жалобу. Проверьте выбранный маршрут.') : undefined}>
    <p>{t('Скопируйте жалобу и передайте её оператору этого Relay самостоятельно.')}</p>
    <dl>
      <dt>{t('Адрес Relay')}</dt><dd><bdi>{route.origin}</bdi></dd>
      <dt>{t('ID Relay')}</dt><dd><bdi>{route.relayId}</bdi></dd>
      <dt>{t('Поколение Relay')}</dt><dd><bdi>{route.generationId}</bdi></dd>
    </dl>
    <div className="form-fields">
      <label>{t('Описание для оператора')}
        <textarea autoFocus rows={4} maxLength={2000} value={details} disabled={status === 'copying'}
          onChange={event => { setDetails(event.currentTarget.value); setStatus('idle'); }}/>
      </label>
      <label className="relay-report-include"><input type="checkbox" checked={includePeerProfileId} disabled={status === 'copying'} onChange={event => {
        setIncludePeerProfileId(event.currentTarget.checked);
        setStatus('idle');
      }}/>{t('Включить ID контакта')}</label>
      {includePeerProfileId && <bdi>{peerProfileId}</bdi>}
    </div>
    {status === 'copied' && <p role="status">{t('Жалоба скопирована.')}</p>}
    <div className="modal-actions">
      <Button type="button" onClick={onClose}>{t('Закрыть')}</Button>
      <Button type="button" variant="primary" disabled={status === 'copying' || !details.trim()}
        onClick={() => void copySelection()}>{t('Скопировать жалобу')}</Button>
    </div>
  </Modal>;
}

function routeAvailability(result?: FriendsRelaySelectionProbeResult) {
  if (result?.status !== 'ready' || result.issue === 'consent-missing' || result.issue === 'route-inactive' ||
      result.issue === 'relay-denied') return 'unverified';
  return result.availability;
}

function probeLabel(result: FriendsRelaySelectionProbeResult | undefined, checking: boolean): string {
  if (checking) return t('Проверяем маршрут доставки…');
  if (!result) return t('Не проверен');
  if (result.status !== 'ready') return t('Проверка недоступна');
  if (result.issue === 'consent-missing') return t('Для доставки нужно согласие устройств.');
  if (result.issue === 'route-inactive') return t('Маршрут доставки сейчас не активен.');
  if (result.issue === 'relay-denied') return t('Relay отклонил запрос проверки.');
  if (result.availability === 'unavailable') return t('Недоступен');
  if (result.availability !== 'reachable') return t('Не проверен');
  return result.roundTripMs === null ? t('Доступен') : t('Доступен · {0} мс', result.roundTripMs);
}
