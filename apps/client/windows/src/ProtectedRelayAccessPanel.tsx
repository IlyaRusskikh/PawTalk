import { useCallback, useEffect, useRef, useState } from 'react';
import { t, useLanguage } from './i18n';
import { membership } from './membership';
import { Button } from './ui/Button';

type RelayView = { canList: boolean };
type Grant = { profileId: string; grantId: string; source: 1 | 2 | 3; issuedAtMs: number; expiresAtMs: number };
type GrantPage = { pageId: string; entries: Grant[]; hasMore: boolean; canEdit: boolean };
type ExpiryPreview = { previewId: string; profileId: string; grantId: string; oldExpiresAtMs: number; expiresAtMs: number; validUntilMs: number };
const sources = { 1: 'Независимый допуск', 2: 'Участие в Community', 3: 'Делегированный допуск' } as const;

export function useProtectedRelayAccess(serverId: string, enabled: boolean) {
  const [result, setResult] = useState<{ serverId: string; view: RelayView }>();
  useEffect(() => {
    setResult(undefined);
    if (!enabled) return;
    let current = true;
    void membership<RelayView | null>('relay.operator.access', { serverId }).then(view => {
      if (current && view) setResult({ serverId, view });
    }).catch(() => {});
    return () => { current = false; };
  }, [enabled, serverId]);
  return enabled && result?.serverId === serverId ? result.view : undefined;
}

export function ProtectedRelayAccessPanel({ serverId, access }: { serverId: string; access: RelayView }) {
  const language = useLanguage();
  const [page, setPage] = useState<GrantPage>();
  const [target, setTarget] = useState<Grant>();
  const [newDate, setNewDate] = useState('');
  const [preview, setPreview] = useState<ExpiryPreview>();
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');
  const generation = useRef(0);
  const pageRef = useRef<GrantPage | undefined>(undefined);

  const clear = useCallback((pageId: string) => {
    void membership('relay.operator.clear', { serverId, pageId }).catch(() => {});
  }, [serverId]);
  const load = useCallback(async (more: boolean) => {
    if (!access.canList) return;
    const oldPage = pageRef.current;
    const request = ++generation.current;
    pageRef.current = undefined;
    setPage(undefined);
    setTarget(undefined);
    setPreview(undefined);
    setError('');
    setBusy(true);
    try {
      const next = await membership<GrantPage>('relay.operator.list', { serverId, ...(more && { pageId: oldPage?.pageId }) });
      if (generation.current !== request) {
        clear(next.pageId);
        return;
      }
      pageRef.current = next;
      setPage(next);
    } catch (failure) {
      if (generation.current === request) setError((failure as Error).message);
    } finally {
      if (generation.current === request) setBusy(false);
    }
  }, [access.canList, clear, serverId]);
  useEffect(() => {
    void load(false);
    return () => {
      generation.current++;
      if (pageRef.current) clear(pageRef.current.pageId);
      pageRef.current = undefined;
    };
  }, [clear, load]);
  useEffect(() => {
    if (!preview) return;
    const timer = setTimeout(() => {
      setPreview(undefined);
      setError(t('Срок подтверждения истёк. Проверьте допуск ещё раз.'));
    }, Math.max(0, preview.validUntilMs - Date.now()));
    return () => clearTimeout(timer);
  }, [preview]);

  function cancelPreview() {
    if (preview) void membership('relay.operator.cancelExpiry', { serverId, previewId: preview.previewId }).catch(() => {});
    setPreview(undefined);
  }

  async function reviewExpiry() {
    if (!target || !page || busy) return;
    const expiresAtMs = new Date(newDate).getTime();
    if (!Number.isSafeInteger(expiresAtMs) || expiresAtMs <= Date.now()) {
      setError(t('Укажите новую дату окончания допуска в будущем.'));
      return;
    }
    const request = ++generation.current;
    setBusy(true);
    setError('');
    setStatus('');
    try {
      const checked = await membership<ExpiryPreview>('relay.operator.previewExpiry', {
        serverId, pageId: page.pageId, profileId: target.profileId, grantId: target.grantId, expiresAtMs,
      });
      if (generation.current === request) setPreview(checked);
    } catch (failure) {
      if (generation.current === request) setError((failure as Error).message);
    } finally {
      if (generation.current === request) setBusy(false);
    }
  }

  async function saveExpiry() {
    if (!preview || busy) return;
    const request = ++generation.current;
    setBusy(true);
    setPreview(undefined);
    setTarget(undefined);
    setError('');
    try {
      await membership('relay.operator.commitExpiry', { serverId, previewId: preview.previewId });
      if (generation.current !== request) return;
      setStatus(t('Срок допуска Relay изменён.'));
      await load(false);
    } catch (failure) {
      if (generation.current !== request) return;
      if (pageRef.current) clear(pageRef.current.pageId);
      pageRef.current = undefined;
      setPage(undefined);
      setError((failure as Error).message);
      setBusy(false);
    }
  }

  const date = (ms: number) => ms <= 8_640_000_000_000_000 ? new Date(ms).toLocaleString(language) : String(ms);
  if (!access.canList) return <p>{t('У вас есть доступ к разделу Relay. Для просмотра списка допусков требуется отдельное разрешение.')}</p>;
  return <div className="form-fields" aria-busy={busy}>
    <div className="modal-actions">
      <Button disabled={busy} onClick={() => { setStatus(''); void load(false); }}>{t('Обновить список')}</Button>
      {page?.hasMore && <Button disabled={busy} onClick={() => { setStatus(''); void load(true); }}>{t('Следующая страница')}</Button>}
    </div>
    {status && <p role="status">{status}</p>}
    {error && <p role="alert" className="text-error">{error}</p>}
    {busy && !page && <p role="status">{t('Загрузка…')}</p>}
    {page && !page.entries.length && <p>{t('Нет действующих допусков Relay.')}</p>}
    {!!page?.entries.length && <ul className="protected-audit-entries">
      {page.entries.map(entry => <li key={`${entry.profileId}:${entry.grantId}`}>
        <strong>{t(sources[entry.source])}</strong>
        <span>{t('Профиль Friends · {0}', entry.profileId)}</span>
        <span>{t('Допуск · {0}', entry.grantId)}</span>
        <time>{t('До {0}', date(entry.expiresAtMs))}</time>
        {page.canEdit && /^[0-9a-f]{64}$/.test(entry.profileId) && <div><Button disabled={busy} onClick={() => {
          setTarget(entry); cancelPreview(); setNewDate(''); setStatus(''); setError('');
        }}>{t('Изменить срок допуска')}</Button></div>}
      </li>)}
    </ul>}
    {target && <div className="form-fields" aria-label={t('Изменить срок допуска')}>
      <div>{t('Допуск · {0}', target.grantId)}</div>
      <div>{t('Профиль Friends · {0}', target.profileId)}</div>
      {preview
        ? <p>{t('Изменить срок с {0} на {1}? При сокращении изменятся и сроки зависимых допусков.', date(preview.oldExpiresAtMs), date(preview.expiresAtMs))}</p>
        : <label>{t('Новый срок допуска')}<input type="datetime-local" disabled={busy} value={newDate}
            onChange={event => setNewDate(event.target.value)} /></label>}
      <div className="modal-actions">
        <Button disabled={busy} onClick={() => { cancelPreview(); setTarget(undefined); setError(''); }}>{t('Отмена')}</Button>
        {preview
          ? <Button disabled={busy} onClick={() => void saveExpiry()}>{t('Подтвердить изменение')}</Button>
          : <Button disabled={busy || !newDate} onClick={() => void reviewExpiry()}>{t('Проверить изменение')}</Button>}
      </div>
    </div>}
  </div>;
}
