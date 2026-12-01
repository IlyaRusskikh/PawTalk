import { useCallback, useEffect, useRef, useState } from 'react';
import { t, useLanguage } from './i18n';
import { membership } from './membership';
import { Button } from './ui/Button';

type Invitation = { inviteId: string; profileId: string; expiresAtMs: number; grantExpiresAtMs: number; state: 0 | 1 | 2 };
type Page = { pageId: string; entries: Invitation[]; hasMore: boolean };
type Preview = Omit<Invitation, 'state'> & { previewId: string; kind: 'create' | 'revoke'; validUntilMs: number };
const profileIdPattern = /^[0-9a-f]{64}$/;
const closed = { 1: 'Приглашение использовано', 2: 'Приглашение отозвано' } as const;

export function ProtectedRelayInvitations({ serverId }: { serverId: string }) {
  const language = useLanguage();
  const [page, setPage] = useState<Page>();
  const [form, setForm] = useState(false);
  const [profileId, setProfileId] = useState('');
  const [inviteUntil, setInviteUntil] = useState('');
  const [grantUntil, setGrantUntil] = useState('');
  const [preview, setPreview] = useState<Preview>();
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const generation = useRef(0);
  const pending = useRef(false);
  const selected = useRef<Preview | undefined>(undefined);
  const cancel = useCallback((review: Preview) => {
    void membership('relay.operator.invites.cancel', { serverId, previewId: review.previewId }).catch(() => {});
  }, [serverId]);

  const work = useCallback(async (action: (current: () => boolean) => Promise<void>) => {
    if (pending.current) return;
    pending.current = true;
    const revision = ++generation.current;
    const current = () => generation.current === revision;
    setBusy(true);
    setError('');
    try { await action(current); }
    catch (failure) { if (current()) setError((failure as Error).message); }
    finally {
      if (current()) {
        pending.current = false;
        setBusy(false);
      }
    }
  }, []);

  const discard = useCallback(() => {
    if (selected.current) cancel(selected.current);
    selected.current = undefined;
    setPreview(undefined);
  }, [cancel]);

  const fetchPage = useCallback(async (current: () => boolean, pageId?: string) => {
    discard();
    setPage(undefined);
    const next = await membership<Page>('relay.operator.invites.list', { serverId, ...(pageId && { pageId }) });
    if (current()) setPage(next);
  }, [discard, serverId]);

  useEffect(() => {
    void work(current => fetchPage(current));
    return () => {
      generation.current++;
      pending.current = false;
      if (selected.current) cancel(selected.current);
      selected.current = undefined;
    };
  }, [cancel, fetchPage, work]);

  useEffect(() => {
    if (!preview) return;
    const timer = setTimeout(() => {
      discard();
      setError(t('Срок подтверждения истёк. Проверьте приглашение ещё раз.'));
    }, Math.max(0, preview.validUntilMs - Date.now()));
    return () => clearTimeout(timer);
  }, [discard, preview]);

  function review(row?: Invitation) {
    if (!page || busy) return;
    if (row && (row.state !== 0 || row.expiresAtMs <= Date.now())) {
      setError(t('Срок приглашения истёк'));
      return;
    }
    const expiresAtMs = new Date(inviteUntil).getTime();
    const grantExpiresAtMs = new Date(grantUntil).getTime();
    if (!row && (!Number.isSafeInteger(expiresAtMs) || !Number.isSafeInteger(grantExpiresAtMs) ||
        expiresAtMs <= Date.now() || grantExpiresAtMs <= expiresAtMs)) {
      setError(t('Срок приглашения должен быть в будущем, а срок допуска — позже срока приглашения.'));
      return;
    }
    const candidate = row ? { kind: 'revoke', inviteId: row.inviteId, profileId: row.profileId }
      : { kind: 'create', profileId, expiresAtMs, grantExpiresAtMs };
    void work(async current => {
      discard();
      setNotice('');
      const checked = await membership<Preview>('relay.operator.invites.preview', { serverId, pageId: page.pageId, ...candidate });
      if (!current()) { cancel(checked); return; }
      selected.current = checked;
      setPreview(checked);
    });
  }

  function confirm() {
    if (!preview || preview.validUntilMs <= Date.now()) return;
    void work(async current => {
      selected.current = undefined;
      setPreview(undefined);
      setForm(false);
      setProfileId('');
      setInviteUntil('');
      setGrantUntil('');
      setPage(undefined);
      try {
        const outcome = await membership<{ kind: 'create' | 'revoke' }>('relay.operator.invites.commit', { serverId, previewId: preview.previewId });
        if (!current()) return;
        setNotice(t(outcome.kind === 'create' ? 'Приглашение Relay создано и скопировано.' : 'Приглашение Relay отозвано.'));
      } catch (failure) {
        if (!current()) return;
        if ((failure as { code?: string }).code === 'RELAY_INVITATION_COPY_FAILED') {
          setNotice(t('Приглашение Relay создано, но скопировать его не удалось. Его можно отозвать в списке.'));
        } else {
          setError(t('Не удалось подтвердить результат. Обновите список приглашений перед повторной попыткой.'));
          return;
        }
      }
      await fetchPage(current);
    });
  }

  const date = (value: number) => value <= 8_640_000_000_000_000 ? new Date(value).toLocaleString(language) : String(value);
  return <section className="form-fields" aria-label={t('Приглашения Relay')} aria-busy={busy}>
    <div className="modal-actions">
      <Button disabled={busy} onClick={() => void work(current => fetchPage(current))}>{t('Обновить список')}</Button>
      {page?.hasMore && <Button disabled={busy} onClick={() => void work(current => fetchPage(current, page.pageId))}>{t('Следующая страница')}</Button>}
      {page && <Button disabled={busy || form} onClick={() => { discard(); setForm(true); setError(''); setNotice(''); }}>{t('Создать приглашение Relay')}</Button>}
    </div>
    {busy && !page && <p role="status">{t('Загрузка…')}</p>}
    {notice && <p role="status">{notice}</p>}
    {error && <p role="alert" className="text-error">{error}</p>}
    {page && !page.entries.length && <p>{t('Приглашений Relay пока нет.')}</p>}
    {!!page?.entries.length && <ul className="protected-audit-entries">
      {page.entries.map(row => {
        const active = row.state === 0 && row.expiresAtMs > Date.now();
        return <li key={row.inviteId}>
          <strong>{t(row.state === 0 ? (active ? 'Ожидает использования' : 'Срок приглашения истёк') : closed[row.state])}</strong>
          <span>{t('Приглашение · {0}', row.inviteId)}</span>
          <span>{t('Профиль Friends · {0}', row.profileId)}</span>
          <time>{t('Приглашение действует до {0}', date(row.expiresAtMs))}</time>
          <time>{t('Допуск действует до {0}', date(row.grantExpiresAtMs))}</time>
          {active && <div><Button disabled={busy} onClick={() => { setForm(false); review(row); }}>{t('Отозвать приглашение Relay')}</Button></div>}
        </li>;
      })}
    </ul>}
    {form && !preview && <form className="form-fields" onSubmit={event => { event.preventDefault(); review(); }}>
      <label>{t('ID профиля Friends')}<input disabled={busy} value={profileId} onChange={event => setProfileId(event.target.value)} /></label>
      <label>{t('Срок приглашения Relay')}<input type="datetime-local" disabled={busy} value={inviteUntil} onChange={event => setInviteUntil(event.target.value)} /></label>
      <label>{t('Срок допуска Relay')}<input type="datetime-local" disabled={busy} value={grantUntil} onChange={event => setGrantUntil(event.target.value)} /></label>
      <div className="modal-actions">
        <Button type="button" disabled={busy} onClick={() => setForm(false)}>{t('Отмена')}</Button>
        <Button type="submit" disabled={busy || !profileIdPattern.test(profileId) || !inviteUntil || !grantUntil}>{t('Проверить приглашение')}</Button>
      </div>
    </form>}
    {preview && <div className="form-fields" aria-label={t('Подтверждение приглашения Relay')}>
      <div>{t('Приглашение · {0}', preview.inviteId)}</div>
      <div>{t('Профиль Friends · {0}', preview.profileId)}</div>
      {preview.kind === 'create' ? <>
        <p>{t('Приглашение действует до {0}', date(preview.expiresAtMs))}</p>
        <p>{t('Допуск действует до {0}', date(preview.grantExpiresAtMs))}</p>
      </> : <p>{t('Неиспользованное приглашение перестанет действовать. Уже выданные допуски не изменятся.')}</p>}
      <div className="modal-actions">
        <Button disabled={busy} onClick={discard}>{t('Отмена')}</Button>
        <Button disabled={busy} variant={preview.kind === 'revoke' ? 'danger' : 'primary'} onClick={confirm}>
          {t(preview.kind === 'create' ? 'Создать и скопировать' : 'Подтвердить отзыв приглашения')}</Button>
      </div>
    </div>}
  </section>;
}
