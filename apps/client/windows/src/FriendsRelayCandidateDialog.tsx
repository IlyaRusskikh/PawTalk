import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { sameRelayRoute } from './FriendsContactCardDialog';
import { t } from './i18n';
import { Modal } from './Modal';
import { Button } from './ui/Button';

type Desktop = NonNullable<Window['desktop']>;
export type FriendsRelayCandidateAccess = { list: NonNullable<Desktop['listFriendsRelayCandidates']>;
  check?: Desktop['checkFriendsRelayCandidate']; confirm?: Desktop['confirmFriendsRelayCandidate']; offer?: Desktop['offerFriendsRelayCandidate'] };
type CandidateRow = { candidate: FriendsRelayCandidate; token?: string; key: string; deadline: number; checkFailed?: true };
const current = (row: CandidateRow) => row.candidate.expiresAtMs > Date.now() && row.deadline > performance.now();
const focused = () => !document.hidden && document.hasFocus();
const quietRetryMs = 5_000;
const quietRetryLimit = 3;

function candidateLabel(row: CandidateRow) {
  switch (row.candidate.status) {
    case 'pending-admission': return t('Требуется допуск к Relay');
    case 'pending-compatibility': return t(row.checkFailed ? 'Не удалось подтвердить совместимость' : 'Совместимость не подтверждена');
    case 'ready-to-confirm': return t('Совместимость подтверждена');
    case 'awaiting-peer-confirmation': return t('Ожидаем подтверждения на обоих устройствах');
    case 'confirmed-standby': return t('Подтверждён на обоих устройствах');
  }
}

export function FriendsRelayCandidateDialog({ peer, list, check, confirm, offer, onClose }: FriendsRelayCandidateAccess & {
  peer: FriendsRelaySelectionRow;
  onClose(): void;
}) {
  const [rows, setRows] = useState<CandidateRow[]>();
  const [loading, setLoading] = useState(false);
  const [quietLoading, setQuietLoading] = useState(false);
  const [checking, setChecking] = useState<string>();
  const [confirming, setConfirming] = useState<string>();
  const [unavailable, setUnavailable] = useState(false);
  const [offers, setOffers] = useState<FriendsRelayOffer[]>([]);
  const [offering, setOffering] = useState(false);
  const [offerResult, setOfferResult] = useState<'queued' | 'submitted' | 'unavailable'>();
  const scope = useRef<object | null>(null);
  const active = useRef(false);
  const actions = useRef<HTMLDivElement>(null);
  const movedFocus = useRef(false);
  const quietRetries = useRef(0);

  const refresh = useCallback(async (quiet = false) => {
    const request = scope.current;
    if (!request || active.current || !focused()) return;
    active.current = true;
    if (quiet) setQuietLoading(true);
    else {
      setRows(undefined);
      setOffers([]);
      setLoading(true);
    }
    setUnavailable(false);
    const result = await list(peer.peerProfileId).catch(() => ({ status: 'unavailable' as const }));
    if (scope.current !== request || !focused()) return;
    active.current = false;
    setLoading(false);
    setQuietLoading(false);
    if (result.status !== 'ready') {
      setRows(undefined);
      setOffers([]);
      setUnavailable(true);
      return;
    }
    setOffers(result.offers ?? []);
    const wall = Date.now();
    const elapsed = performance.now();
    setRows(result.items.filter(item => wall < item.expiresAtMs && !sameRelayRoute(item.route, peer.route)).map(({ token, ...candidate }) => ({
      candidate,
      token: candidate.status === 'pending-compatibility' || (candidate.status === 'ready-to-confirm' && candidate.canConfirm === true) ? token : undefined,
      key: JSON.stringify([candidate.route.origin, candidate.route.relayId, candidate.route.generationId, candidate.route.tlsFingerprint, candidate.revision]),
      deadline: elapsed + candidate.expiresAtMs - wall,
    })));
  }, [list, peer]);

  useLayoutEffect(() => {
    scope.current = {};
    quietRetries.current = 0;
    void refresh();
    return () => { scope.current = null; active.current = false; };
  }, [refresh]);

  useEffect(() => {
    if (!rows?.length) return;
    const remaining = Math.min(...rows.map(row => Math.min(row.deadline - performance.now(), row.candidate.expiresAtMs - Date.now())));
    const timer = window.setTimeout(() => setRows(value => value?.filter(current)), Math.max(0, Math.ceil(remaining)));
    return () => window.clearTimeout(timer);
  }, [rows]);

  useEffect(() => {
    const waiting = rows?.filter(row => row.candidate.status === 'awaiting-peer-confirmation' && current(row));
    const request = scope.current;
    if (!request || !waiting?.length || loading || quietLoading || checking || confirming || quietRetries.current >= quietRetryLimit) return;
    const timer = window.setTimeout(() => {
      if (scope.current !== request || active.current || !focused() || !waiting.some(current)) return;
      quietRetries.current++;
      void refresh(true);
    }, quietRetryMs);
    return () => window.clearTimeout(timer);
  }, [rows, loading, quietLoading, checking, confirming, refresh]);

  useLayoutEffect(() => {
    if (!movedFocus.current) return;
    movedFocus.current = false;
    if (focused()) actions.current?.querySelector<HTMLButtonElement>('[data-refresh-proposals]')?.focus();
  }, [rows]);

  async function checkCandidate(row: CandidateRow, control: HTMLButtonElement) {
    const request = scope.current;
    if (!check || !request || active.current || !focused() || !row.token || row.candidate.status !== 'pending-compatibility' || !current(row)) return;
    active.current = true;
    setChecking(row.key);
    const result = await check(peer.peerProfileId, row.token).catch(() => ({ status: 'unavailable' as const }));
    if (scope.current !== request || !focused()) return;
    active.current = false;
    setChecking(undefined);
    movedFocus.current = document.activeElement === control;
    if (result.status !== 'ready' || result.candidate.revision !== row.candidate.revision ||
        !sameRelayRoute(result.candidate.route, row.candidate.route)) {
      setRows(undefined);
      setUnavailable(true);
      return;
    }
    const { confirmationToken, ...reply } = result.candidate;
    const candidate = { ...reply, expiresAtMs: Math.min(row.candidate.expiresAtMs, reply.expiresAtMs) };
    const token = candidate.status === 'ready-to-confirm' && candidate.canConfirm === true ? confirmationToken : undefined;
    setRows(value => value?.map<CandidateRow>(item => item === row ? { candidate, key: row.key, deadline: row.deadline,
      token, ...(candidate.status === 'pending-compatibility' && { checkFailed: true }) } : item).filter(current));
  }

  async function confirmCandidate(row: CandidateRow, control: HTMLButtonElement) {
    const request = scope.current;
    if (!confirm || !request || active.current || !focused() || !row.token || row.candidate.canConfirm !== true ||
        row.candidate.status !== 'ready-to-confirm' || !current(row)) return;
    active.current = true;
    setUnavailable(false);
    setConfirming(row.key);
    const { route, revision } = row.candidate;
    const result = await confirm(peer.peerProfileId, row.token).catch(() => ({ status: 'unavailable' as const }));
    if (scope.current !== request || !focused()) return;
    active.current = false;
    setConfirming(undefined);
    movedFocus.current = document.activeElement === control;
    if (result.status === 'cancelled') {
      setRows(value => value?.map(item => item === row ? { ...row, token: undefined } : item));
      return;
    }
    if (result.status !== 'ready' || result.candidate.revision !== revision || !sameRelayRoute(result.candidate.route, route) ||
        (result.candidate.status !== 'awaiting-peer-confirmation' && result.candidate.status !== 'confirmed-standby')) {
      setRows(undefined);
      setUnavailable(true);
      return;
    }
    const candidate = { ...result.candidate, expiresAtMs: Math.min(row.candidate.expiresAtMs, result.candidate.expiresAtMs) };
    setRows(value => value?.map(item => item === row ? { candidate, key: row.key, deadline: row.deadline } : item).filter(current));
  }

  async function sendOffer(choice: FriendsRelayOffer) {
    const request = scope.current;
    if (!offer || !request || active.current || !focused() || !offers.includes(choice)) return;
    active.current = true;
    setOffering(true);
    setOfferResult(undefined);
    try {
      const result = await offer(peer.peerProfileId, choice.token);
      if (scope.current !== request || !focused()) return;
      setOfferResult(result.status === 'submitted' || result.status === 'queued' ? result.status : 'unavailable');
    } catch {
      if (scope.current === request && focused()) setOfferResult('unavailable');
    } finally {
      if (scope.current === request) {
        active.current = false;
        setOffering(false);
        setOffers(value => value.filter(item => item !== choice));
        if (focused()) actions.current?.querySelector<HTMLButtonElement>('[data-refresh-proposals]')?.focus();
      }
    }
  }

  const shown = rows?.filter(current);
  const busy = loading || quietLoading || checking !== undefined || confirming !== undefined || offering;
  return <Modal title={t('Предложения Relay')} className="friends-relay-candidate-dialog" onClose={onClose}
    error={unavailable ? t('Не удалось проверить предложения Relay. Обновите список.') : undefined}>
    <p>{t('Контакт')} <bdi>{peer.alias ?? peer.peerProfileId}</bdi></p>
    <p>{t('Основной маршрут')} <bdi>{peer.route.origin}</bdi></p>
    {loading && <p role="status">{t('Загружаем список…')}</p>}
    {shown && !shown.length && <p role="status">{t('Для этого контакта нет предложений Relay.')}</p>}
    {!!shown?.length && <table><thead><tr><th scope="col">{t('Узел доставки')}</th>
      <th scope="col">{t('Состояние')}</th><th scope="col">{t('Действия')}</th></tr></thead>
      <tbody>{shown.map(row => <tr key={row.key}>
        <td><bdi>{row.candidate.route.origin}</bdi></td>
        <td><span role="status">{checking === row.key ? t('Проверяем совместимость…') :
          confirming === row.key ? t('Подтверждаем подключение…') : candidateLabel(row)}</span></td>
        <td>{check && row.candidate.status === 'pending-compatibility' && row.token && <Button type="button" aria-disabled={busy || undefined}
          onClick={event => void checkCandidate(row, event.currentTarget)}>{t('Проверить совместимость')}</Button>}
          {confirm && row.candidate.status === 'ready-to-confirm' && row.candidate.canConfirm === true && row.token &&
            <Button type="button" aria-disabled={busy || undefined}
              onClick={event => void confirmCandidate(row, event.currentTarget)}>{t('Подтвердить подключение')}</Button>}</td>
      </tr>)}</tbody>
    </table>}
    {shown?.some(row => row.candidate.status === 'ready-to-confirm') &&
      <p>{t('Для первого подключения к предложенному Relay потребуется отдельное подтверждение на обоих устройствах.')}</p>}
    {offer && offers.length > 0 && <section>
      <h3>{t('Предложить свой Relay')}</h3>
      <ul>{offers.map(choice => <li key={choice.token}>
        <bdi>{choice.label}</bdi> · <bdi>{choice.device}</bdi>{' '}
        <Button type="button" aria-disabled={busy || undefined}
          onClick={() => { if (!busy) void sendOffer(choice); }}>{t('Отправить предложение')}</Button>
      </li>)}</ul>
    </section>}
    {offerResult && <p role={offerResult === 'unavailable' ? 'alert' : 'status'}>{t(offerResult === 'submitted'
      ? 'Предложение принято Relay.' : offerResult === 'queued' ? 'Предложение сохранено для повторной отправки.'
        : 'Не удалось отправить предложение. Проверьте основной маршрут и обновите список.')}</p>}
    <div className="modal-actions" ref={actions}>
      <Button type="button" onClick={onClose}>{t('Закрыть')}</Button>
      <Button type="button" data-refresh-proposals aria-disabled={busy || undefined} onClick={() => void refresh()}>{t('Обновить предложения')}</Button>
    </div>
  </Modal>;
}
