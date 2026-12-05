import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { t, useLanguage } from './i18n';
import { membership } from './membership';
import { Button } from './ui/Button';
import { ProtectedRelayObservations } from './ProtectedRelayObservations';
import { ProtectedRelayInvitations } from './ProtectedRelayInvitations';
import { ProtectedRelayGrantPolicy } from './ProtectedRelayGrantPolicy';

type RelayView = { viewId?: string; canList: boolean; canViewHealth?: boolean; canViewAudit?: boolean; canManageInvites?: boolean; canManageGrantPolicy?: boolean };
type Grant = { profileId: string; grantId: string; source: 1 | 2 | 3; issuedAtMs: number; expiresAtMs: number };
type GrantPage = { pageId: string; entries: Grant[]; hasMore: boolean; canEdit: boolean; canReadProfileStatus?: boolean; canReadProfileDetails?: boolean; canMutate?: boolean };
type Mutation = 'expiry' | 'issue' | 'revoke' | 'ban' | 'lift';
type Draft = { kind: Mutation; profileId: string; grantId?: string };
type Preview = { previewId: string; profileId: string; grantId?: string; oldExpiresAtMs?: number; expiresAtMs?: number; validUntilMs: number };
type ProfileStatus = { profileId: string; banned: boolean };
type ProfileDetails = { profileId: string; observedAtMs: number; deviceCount?: number; connections?: number; lastActivityAtMs?: number };
const sources = { 1: 'Независимый допуск', 2: 'Участие в Community', 3: 'Делегированный допуск' } as const;
const labels: Record<Mutation, string> = {
  expiry: 'Изменить срок допуска', issue: 'Выдать допуск Relay', revoke: 'Отозвать допуск Relay',
  ban: 'Заблокировать профиль в Relay', lift: 'Снять блокировку профиля в Relay',
};
const results: Record<Mutation, string> = {
  expiry: 'Срок допуска Relay изменён.', issue: 'Допуск Relay выдан.', revoke: 'Допуск Relay отозван.',
  ban: 'Профиль заблокирован в Relay.', lift: 'Блокировка профиля в Relay снята.',
};
const validProfile = (value: string) => /^[0-9a-f]{64}$/.test(value);
const requiresDate = (kind: Mutation) => kind === 'expiry' || kind === 'issue';

const relayAccessRefreshMs = 15_000;

export function useProtectedRelayAccess(serverId: string, profileId: string | undefined, enabled: boolean, observing: boolean) {
  const observingRef = useRef(observing);
  const refreshActive = useRef<() => void>(undefined);
  useLayoutEffect(() => {
    observingRef.current = observing;
    if (observing) refreshActive.current?.();
  }, [observing]);
  const [revision, invalidate] = useState(0);
  const [result, setResult] = useState<{ serverId: string; profileId: string; revision: number; view: RelayView }>();
  useEffect(() => {
    if (!enabled || !profileId) return;
    const changed = window.desktop?.onMembershipChanged?.(event => {
      if (event?.serverId === serverId && !event.nickname) invalidate(value => value + 1);
    });
    const protectedChanged = window.desktop?.onMembershipProtectedEvent?.(event => {
      if (event.serverId === serverId && (event.type === 'state' || event.type === 'resync' || event.type === 'status')) {
        invalidate(value => value + 1);
      }
    });
    return () => { changed?.(); protectedChanged?.(); };
  }, [enabled, profileId, serverId]);
  useEffect(() => {
    setResult(undefined);
    if (!enabled || !profileId) return;
    const currentProfile = profileId;
    let current = true;
    let pending = false;
    let hasAccess = false;
    async function refresh() {
      if (!current || pending) return;
      pending = true;
      try {
        const view = await membership<RelayView | null>('relay.operator.access', { serverId });
        hasAccess = !!view;
        if (current) setResult(view ? { serverId, profileId: currentProfile, revision, view } : undefined);
      } catch {
        hasAccess = false;
        if (current) setResult(undefined);
      } finally {
        pending = false;
      }
    }
    function refreshVisible() {
      if (hasAccess && observingRef.current && !document.hidden && document.hasFocus()) void refresh();
    }
    refreshActive.current = refreshVisible;
    void refresh();
    const timer = window.setInterval(refreshVisible, relayAccessRefreshMs);
    window.addEventListener('focus', refreshVisible);
    return () => {
      current = false;
      refreshActive.current = undefined;
      window.clearInterval(timer);
      window.removeEventListener('focus', refreshVisible);
    };
  }, [enabled, profileId, revision, serverId]);
  return enabled && result?.serverId === serverId && result.profileId === profileId && result.revision === revision ? result.view : undefined;
}

const sections = { grants: 'Допуски Relay', health: 'Состояние Relay', audit: 'Аудит Relay', invites: 'Приглашения Relay', policy: 'Политика Relay' };
type RelaySection = keyof typeof sections;

export function ProtectedRelayAccessPanel({ serverId, access }: { serverId: string; access: RelayView }) {
  const [selection, setSelection] = useState<RelaySection>();
  const available: RelaySection[] = [];
  if (access.canList) available.push('grants');
  if (access.canViewHealth) available.push('health');
  if (access.canViewAudit) available.push('audit');
  if (access.canManageInvites) available.push('invites');
  if (access.canManageGrantPolicy) available.push('policy');
  if (!available.length) return <p>{t('У вас есть доступ к разделу Relay. Для просмотра списка допусков требуется отдельное разрешение.')}</p>;
  const active = selection && available.includes(selection) ? selection : available[0];
  return <div className="form-fields">
    {available.length > 1 && <div className="modal-actions" role="group" aria-label={t('Разделы Relay')}>
      {available.map(view => <Button key={view} aria-pressed={active === view} onClick={() => setSelection(view)}>{t(sections[view])}</Button>)}
    </div>}
    {active === 'grants' && <RelayGrants serverId={serverId}/>}
    {active === 'invites' && <ProtectedRelayInvitations serverId={serverId}/>}
    {active === 'policy' && <ProtectedRelayGrantPolicy key={serverId} serverId={serverId}/>}
    {(active === 'health' || active === 'audit') && <ProtectedRelayObservations key={active} serverId={serverId} kind={active}/>}
  </div>;
}

function RelayGrants({ serverId }: { serverId: string }) {
  const language = useLanguage();
  const [page, setPage] = useState<GrantPage>();
  const [target, setTarget] = useState<Draft>();
  const [profileInput, setProfileInput] = useState('');
  const [profile, setProfile] = useState<ProfileStatus>();
  const [details, setDetails] = useState<ProfileDetails>();
  const [newDate, setNewDate] = useState('');
  const [preview, setPreview] = useState<Preview>();
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');
  const generation = useRef(0);
  const checkingProfile = useRef(false);
  const pageRef = useRef<GrantPage | undefined>(undefined);

  const clear = useCallback((pageId: string) => {
    void membership('relay.operator.clear', { serverId, pageId }).catch(() => {});
  }, [serverId]);
  const load = useCallback(async (more: boolean) => {
    const oldPage = pageRef.current;
    const request = ++generation.current;
    pageRef.current = undefined;
    setPage(undefined);
    setProfile(undefined);
    setDetails(undefined);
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
  }, [clear, serverId]);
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
    if (preview && target) {
      const action = target.kind === 'expiry' ? 'relay.operator.cancelExpiry' : 'relay.operator.cancelAction';
      void membership(action, { serverId, previewId: preview.previewId }).catch(() => {});
    }
    setPreview(undefined);
  }

  function selectDraft(draft: Draft) {
    cancelPreview();
    setTarget(draft);
    setNewDate('');
    setStatus('');
    setError('');
  }

  async function checkProfile(profileId: string) {
    if (!page || busy || checkingProfile.current || !validProfile(profileId)) return;
    checkingProfile.current = true;
    cancelPreview();
    setProfileInput(profileId);
    setTarget(undefined);
    const request = ++generation.current;
    const current = () => generation.current === request;
    setBusy(true);
    setError('');
    setStatus('');
    setProfile(undefined);
    setDetails(undefined);
    const input = { serverId, pageId: page.pageId, profileId };
    try {
      let banned = false;
      if (page.canReadProfileStatus) {
        const checked = await membership<ProfileStatus>('relay.operator.profileStatus', input);
        if (!current()) return;
        banned = checked.banned;
        setProfile(checked);
      }
      if (page.canReadProfileDetails && !banned) {
        const measured = await membership<ProfileDetails>('relay.operator.profileDetails', input).catch((failure: Error & { code?: string }) => {
          if (failure.code === 'RELAY_OPERATOR_DENIED') throw new Error(t('Не удалось получить сведения о профиле Relay.'));
          throw failure;
        });
        if (current()) setDetails(measured);
      }
    } catch (failure) {
      if (current()) setError((failure as Error).message);
    } finally {
      if (current()) {
        checkingProfile.current = false;
        setBusy(false);
      }
    }
  }

  async function reviewAction() {
    if (!target || !page || busy) return;
    const expiresAtMs = requiresDate(target.kind) ? new Date(newDate).getTime() : undefined;
    if (expiresAtMs !== undefined && (!Number.isSafeInteger(expiresAtMs) || expiresAtMs <= Date.now())) {
      setError(t('Укажите новую дату окончания допуска в будущем.'));
      return;
    }
    const request = ++generation.current;
    setBusy(true);
    setError('');
    setStatus('');
    try {
      const action = target.kind === 'expiry' ? 'relay.operator.previewExpiry' : 'relay.operator.previewAction';
      const checked = await membership<Preview>(action, {
        serverId, pageId: page.pageId, profileId: target.profileId,
        ...(target.kind !== 'expiry' && { kind: target.kind }), ...(target.grantId && { grantId: target.grantId }),
        ...(expiresAtMs !== undefined && { expiresAtMs }),
      });
      if (generation.current === request) setPreview(checked);
    } catch (failure) {
      if (generation.current === request) setError((failure as Error).message);
    } finally {
      if (generation.current === request) setBusy(false);
    }
  }

  async function saveAction() {
    if (!target || !preview || busy) return;
    const { kind } = target;
    const request = ++generation.current;
    setBusy(true);
    setPreview(undefined);
    setTarget(undefined);
    setError('');
    try {
      const action = kind === 'expiry' ? 'relay.operator.commitExpiry' : 'relay.operator.commitAction';
      await membership(action, { serverId, previewId: preview.previewId });
      if (generation.current !== request) return;
      setStatus(t(results[kind]));
      await load(false);
    } catch (failure) {
      if (generation.current !== request) return;
      if (pageRef.current) clear(pageRef.current.pageId);
      pageRef.current = undefined;
      setPage(undefined);
      setProfile(undefined);
      setDetails(undefined);
      setError((failure as Error).message);
      setBusy(false);
    }
  }

  const date = (ms: number) => ms <= 8_640_000_000_000_000 ? new Date(ms).toLocaleString(language) : String(ms);
  function effect(kind: Mutation, reviewed: Preview) {
    switch (kind) {
      case 'expiry': return t('Изменить срок с {0} на {1}? При сокращении изменятся и сроки зависимых допусков.', date(reviewed.oldExpiresAtMs!), date(reviewed.expiresAtMs!));
      case 'issue': return t('Выдать независимый допуск до {0}?', date(reviewed.expiresAtMs!));
      case 'revoke': return t('Будут отозваны этот допуск и выданные на его основе допуски. Другие основания доступа сохраняются.');
      case 'ban': return t('Новые допуски для профиля будут запрещены. Его текущие и зависимые допуски будут отозваны.');
      case 'lift': return t('Профиль снова сможет получить новый допуск. Ранее отозванные допуски не восстановятся.');
    }
  }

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
        {(page.canEdit || page.canReadProfileDetails) && validProfile(entry.profileId) && <div className="modal-actions">
          {page.canReadProfileDetails && <Button disabled={busy} onClick={() => void checkProfile(entry.profileId)}>{t('Сведения о профиле Relay')}</Button>}
          {page.canEdit && <Button disabled={busy} onClick={() => selectDraft({ kind: 'expiry', profileId: entry.profileId, grantId: entry.grantId })}>
            {t(labels.expiry)}</Button>}
          {page.canMutate && <Button disabled={busy} onClick={() => selectDraft({ kind: 'revoke', profileId: entry.profileId, grantId: entry.grantId })}>
            {t(labels.revoke)}</Button>}
        </div>}
      </li>)}
    </ul>}
    {(page?.canReadProfileStatus || page?.canReadProfileDetails) && <div className="form-fields">
      <label>{t('ID профиля Friends')}<input value={profileInput} disabled={busy} onChange={event => {
        setProfileInput(event.target.value); setProfile(undefined); setDetails(undefined); setTarget(undefined); cancelPreview();
      }} /></label>
      <div className="modal-actions"><Button disabled={busy || !validProfile(profileInput)} onClick={() => void checkProfile(profileInput)}>
        {t('Проверить профиль Relay')}</Button></div>
      {details && <section className="form-fields" aria-label={t('Сведения о профиле Relay')}>
        <p>{t('Профиль Friends · {0}', details.profileId)}</p>
        <p>{t('Измерено {0}', date(details.observedAtMs))}</p>
        <dl className="form-fields">
          <div><dt>{t('Устройства в проверенном реестре')}</dt><dd>{details.deviceCount?.toLocaleString(language) ?? t('Не измерено')}</dd></div>
          <div><dt>{t('Авторизованные сеансы Relay')}</dt><dd>{details.connections?.toLocaleString(language) ?? t('Не измерено')}</dd></div>
          <div><dt>{t('Последняя подтверждённая активность в Relay')}</dt>
            <dd>{details.lastActivityAtMs === undefined ? t('Не измерено') : date(details.lastActivityAtMs)}</dd></div>
        </dl>
      </section>}
      {profile && <>
        <p>{t(profile.banned ? 'Профиль заблокирован в Relay.' : 'Профиль не заблокирован в Relay.')}</p>
        {page.canMutate && <div className="modal-actions">
          {!profile.banned && <Button disabled={busy} onClick={() => selectDraft({ kind: 'issue', profileId: profile.profileId })}>{t(labels.issue)}</Button>}
          {profile.banned
            ? <Button disabled={busy} onClick={() => selectDraft({ kind: 'lift', profileId: profile.profileId })}>{t(labels.lift)}</Button>
            : <Button disabled={busy} onClick={() => selectDraft({ kind: 'ban', profileId: profile.profileId })}>{t(labels.ban)}</Button>}
        </div>}
      </>}
    </div>}
    {target && <div className="form-fields" aria-label={t(labels[target.kind])}>
      {(preview?.grantId || target.grantId) && <div>{t('Допуск · {0}', preview?.grantId || target.grantId)}</div>}
      <div>{t('Профиль Friends · {0}', target.profileId)}</div>
      {preview ? <p>{effect(target.kind, preview)}</p> : (requiresDate(target.kind) &&
        <label>{t('Новый срок допуска')}<input type="datetime-local" disabled={busy} value={newDate}
          onChange={event => setNewDate(event.target.value)} /></label>)}
      <div className="modal-actions">
        <Button disabled={busy} onClick={() => { cancelPreview(); setTarget(undefined); setError(''); }}>{t('Отмена')}</Button>
        {preview
          ? <Button disabled={busy} onClick={() => void saveAction()}>{t('Подтвердить изменение')}</Button>
          : <Button disabled={busy || requiresDate(target.kind) && !newDate} onClick={() => void reviewAction()}>{t('Проверить изменение')}</Button>}
      </div>
    </div>}
  </div>;
}
