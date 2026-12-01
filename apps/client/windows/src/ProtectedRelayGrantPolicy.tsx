import { useCallback, useEffect, useRef, useState } from 'react';
import { t, useLanguage } from './i18n';
import { membership } from './membership';
import { Button } from './ui/Button';

type PolicyView = { viewId: string; hostMaxGrantLifetimeMs: number; configuredMaxGrantLifetimeMs: number; effectiveMaxGrantLifetimeMs: number };
type Preview = { previewId: string; configuredMaxGrantLifetimeMs: number; maxGrantLifetimeMs: number };
const units = { minutes: 60_000, hours: 3_600_000 };
const policyAction = (action: string) => 'relay.operator.grantPolicy.' + action;

export function ProtectedRelayGrantPolicy({ serverId }: { serverId: string }) {
  const language = useLanguage();
  const [policy, setPolicy] = useState<PolicyView>();
  const [preview, setPreview] = useState<Preview>();
  const [inherit, setInherit] = useState(false);
  const [unit, setUnit] = useState<keyof typeof units>('hours');
  const [amount, setAmount] = useState('');
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState('');
  const request = useRef<object | undefined>(undefined);
  const viewId = useRef<string | undefined>(undefined);

  const clearView = useCallback((id: string) => {
    void membership(policyAction('clear'), { serverId, viewId: id }).catch(() => {});
  }, [serverId]);

  const refresh = useCallback(async () => {
    const reading = {};
    request.current = reading;
    if (viewId.current) clearView(viewId.current);
    viewId.current = undefined;
    setPolicy(undefined);
    setPreview(undefined);
    setBusy(true);
    setError('');
    try {
      const current = await membership<PolicyView>(policyAction('read'), { serverId });
      if (request.current !== reading) {
        clearView(current.viewId);
        return;
      }
      viewId.current = current.viewId;
      setPolicy(current);
      const chosen = current.configuredMaxGrantLifetimeMs;
      const displayUnit = chosen % units.hours === 0 ? 'hours' : 'minutes';
      setInherit(chosen === 0);
      setUnit(displayUnit);
      setAmount(chosen > 0 && chosen % units[displayUnit] === 0 ? String(chosen / units[displayUnit]) : '');
    } catch (failure) {
      if (request.current === reading) setError((failure as Error).message);
    } finally {
      if (request.current === reading) {
        request.current = undefined;
        setBusy(false);
      }
    }
  }, [clearView, serverId]);

  useEffect(() => {
    void refresh();
    return () => {
      request.current = undefined;
      if (viewId.current) clearView(viewId.current);
      viewId.current = undefined;
    };
  }, [clearView, refresh]);

  const setting = inherit ? 0 : /^\d+$/.test(amount) && Number(amount) > 0 ? Number(amount) * units[unit] : NaN;
  const validSetting = policy && Number.isSafeInteger(setting) && setting <= policy.hostMaxGrantLifetimeMs;

  async function review() {
    if (request.current || !policy || !validSetting || setting === policy.configuredMaxGrantLifetimeMs) return;
    const reviewing = {};
    request.current = reviewing;
    setBusy(true);
    setError('');
    setSaved(false);
    try {
      const result = await membership<Preview>(policyAction('preview'), { serverId, viewId: policy.viewId, maxGrantLifetimeMs: setting });
      if (request.current === reviewing) setPreview(result);
      else void membership(policyAction('cancel'), { serverId, previewId: result.previewId }).catch(() => {});
    } catch (failure) {
      if (request.current === reviewing) await reloadAfterError(failure);
    } finally {
      if (request.current === reviewing) {
        request.current = undefined;
        setBusy(false);
      }
    }
  }

  async function reloadAfterError(failure: unknown) {
    const error = failure as Error & { code?: string };
    await refresh();
    if (viewId.current) setError(error.code === 'RELAY_OPERATOR_HEAD_CHANGED'
      ? t('Политика Relay изменилась. Проверьте обновлённый срок.') : error.message);
  }

  async function apply() {
    if (!preview || request.current) return;
    const applying = {};
    request.current = applying;
    const { previewId } = preview;
    setPreview(undefined);
    setBusy(true);
    try {
      await membership(policyAction('commit'), { serverId, previewId });
      if (request.current !== applying) return;
      setSaved(true);
      await refresh();
    } catch (failure) {
      if (request.current === applying) await reloadAfterError(failure);
    }
  }

  function cancel() {
    if (!preview) return;
    void membership(policyAction('cancel'), { serverId, previewId: preview.previewId }).catch(() => {});
    setPreview(undefined);
  }

  const duration = (value: number) => value === 0 ? t('Использовать предел хоста') : value % units.hours === 0
    ? t('{0} ч', (value / units.hours).toLocaleString(language)) : value % units.minutes === 0
      ? t('{0} мин', (value / units.minutes).toLocaleString(language)) : t('{0} с', (value / 1000).toLocaleString(language));

  return <section className="form-fields" aria-label={t('Политика Relay')} aria-busy={busy}>
    <div><Button disabled={busy || !!preview} onClick={() => { setSaved(false); void refresh(); }}>{t('Обновить политику Relay')}</Button></div>
    <p>{t('Лимит действует при выдаче прямых допусков, создании приглашений и продлении допусков Relay. Текущие сроки допусков и приглашений сохраняются.')}</p>
    {busy && <p role="status">{t('Загрузка…')}</p>}
    {saved && <p role="status">{t('Политика Relay сохранена.')}</p>}
    {error && <p role="alert" className="text-error">{error}</p>}
    {policy && <>
      <dl className="form-fields">
        <div><dt>{t('Предел хоста')}</dt><dd>{duration(policy.hostMaxGrantLifetimeMs)}</dd></div>
        <div><dt>{t('Настроенный предел')}</dt><dd>{duration(policy.configuredMaxGrantLifetimeMs)}</dd></div>
        <div><dt>{t('Действующий предел')}</dt><dd>{duration(policy.effectiveMaxGrantLifetimeMs)}</dd></div>
      </dl>
      {preview ? <div className="form-fields" role="group" aria-label={t('Подтверждение срока новых допусков Relay')}>
        <p>{t('Изменить предел с {0} на {1}?', duration(preview.configuredMaxGrantLifetimeMs), duration(preview.maxGrantLifetimeMs))}</p>
        <div className="modal-actions">
          <Button onClick={cancel}>{t('Отмена')}</Button>
          <Button variant="primary" onClick={() => void apply()}>{t('Подтвердить изменение политики Relay')}</Button>
        </div>
      </div> : <form className="form-fields" onSubmit={event => { event.preventDefault(); void review(); }}>
        <label><input type="checkbox" checked={inherit} disabled={busy} onChange={event => setInherit(event.target.checked)}/>{t('Использовать предел хоста')}</label>
        {!inherit && <>
          <label>{t('Лимит срока новых допусков Relay')}<input type="number" min="1" step="1" value={amount} disabled={busy}
            onChange={event => setAmount(event.target.value)}/></label>
          <label>{t('Единица времени')}<select value={unit} disabled={busy} onChange={event => setUnit(event.target.value as keyof typeof units)}>
            <option value="hours">{t('Часы')}</option><option value="minutes">{t('Минуты')}</option>
          </select></label>
        </>}
        {!inherit && amount && !validSetting && <p className="text-error">{t('Укажите целое число в пределах лимита хоста.')}</p>}
        <div className="modal-actions"><Button type="submit" variant="primary" disabled={busy || !validSetting || setting === policy.configuredMaxGrantLifetimeMs}>
          {t('Проверить изменение политики Relay')}</Button></div>
      </form>}
    </>}
  </section>;
}
