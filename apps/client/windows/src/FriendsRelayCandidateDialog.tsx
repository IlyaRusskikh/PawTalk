import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { sameRelayRoute } from './FriendsContactCardDialog';
import { t } from './i18n';
import { Modal } from './Modal';
import { Button } from './ui/Button';

type Desktop = NonNullable<Window['desktop']>;
export type FriendsRelayCandidateAccess = { list: NonNullable<Desktop['listFriendsRelayCandidates']>;
  check?: Desktop['checkFriendsRelayCandidate'] };
type CandidateRow = { candidate: FriendsRelayCandidate; token?: string; key: string; deadline: number; checkFailed?: true };
const current = (row: CandidateRow) => row.candidate.expiresAtMs > Date.now() && row.deadline > performance.now();
const focused = () => !document.hidden && document.hasFocus();

function candidateLabel(row: CandidateRow) {
  switch (row.candidate.status) {
    case 'pending-admission': return t('Требуется допуск к Relay');
    case 'pending-compatibility': return t(row.checkFailed ? 'Не удалось подтвердить совместимость' : 'Совместимость не подтверждена');
    case 'ready-to-confirm': return t('Совместимость подтверждена');
  }
}

export function FriendsRelayCandidateDialog({ peer, list, check, onClose }: FriendsRelayCandidateAccess & {
  peer: FriendsRelaySelectionRow;
  onClose(): void;
}) {
  const [rows, setRows] = useState<CandidateRow[]>();
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState<string>();
  const [unavailable, setUnavailable] = useState(false);
  const scope = useRef<object | null>(null);
  const active = useRef(false);
  const actions = useRef<HTMLDivElement>(null);
  const movedFocus = useRef(false);

  const refresh = useCallback(async () => {
    const request = scope.current;
    if (!request || active.current || !focused()) return;
    active.current = true;
    setRows(undefined);
    setLoading(true);
    setUnavailable(false);
    const result = await list(peer.peerProfileId).catch(() => ({ status: 'unavailable' as const }));
    if (scope.current !== request || !focused()) return;
    active.current = false;
    setLoading(false);
    if (result.status !== 'ready') {
      setUnavailable(true);
      return;
    }
    const wall = Date.now();
    const elapsed = performance.now();
    setRows(result.items.filter(item => wall < item.expiresAtMs && !sameRelayRoute(item.route, peer.route)).map(({ token, ...candidate }) => ({
      candidate,
      token: candidate.status === 'pending-compatibility' ? token : undefined,
      key: JSON.stringify([candidate.route.origin, candidate.route.relayId, candidate.route.generationId, candidate.route.tlsFingerprint, candidate.revision]),
      deadline: elapsed + candidate.expiresAtMs - wall,
    })));
  }, [list, peer]);

  useLayoutEffect(() => {
    scope.current = {};
    void refresh();
    return () => { scope.current = null; active.current = false; };
  }, [refresh]);

  useEffect(() => {
    if (!rows?.length) return;
    const remaining = Math.min(...rows.map(row => Math.min(row.deadline - performance.now(), row.candidate.expiresAtMs - Date.now())));
    const timer = window.setTimeout(() => setRows(value => value?.filter(current)), Math.max(0, Math.ceil(remaining)));
    return () => window.clearTimeout(timer);
  }, [rows]);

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
    const candidate = { ...result.candidate, expiresAtMs: Math.min(row.candidate.expiresAtMs, result.candidate.expiresAtMs) };
    setRows(value => value?.map<CandidateRow>(item => item === row ? { candidate, key: row.key, deadline: row.deadline,
      ...(candidate.status === 'pending-compatibility' && { checkFailed: true }) } : item).filter(current));
  }

  const shown = rows?.filter(current);
  const busy = loading || checking !== undefined;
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
        <td><span role="status">{checking === row.key ? t('Проверяем совместимость…') : candidateLabel(row)}</span></td>
        <td>{check && row.candidate.status === 'pending-compatibility' && row.token && <Button type="button" aria-disabled={busy || undefined}
          onClick={event => void checkCandidate(row, event.currentTarget)}>{t('Проверить совместимость')}</Button>}</td>
      </tr>)}</tbody>
    </table>}
    {shown?.some(row => row.candidate.status === 'ready-to-confirm') &&
      <p>{t('Для первого подключения к предложенному Relay потребуется отдельное подтверждение на обоих устройствах.')}</p>}
    <div className="modal-actions" ref={actions}>
      <Button type="button" onClick={onClose}>{t('Закрыть')}</Button>
      <Button type="button" data-refresh-proposals aria-disabled={busy || undefined} onClick={() => void refresh()}>{t('Обновить предложения')}</Button>
    </div>
  </Modal>;
}
