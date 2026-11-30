import { useCallback, useEffect, useRef, useState } from 'react';
import { t, useLanguage } from './i18n';
import { membership } from './membership';
import { Button } from './ui/Button';

const metricLabels = {
  profiles: 'Активные профили Relay', externalProfiles: 'Внешние профили Relay', grantRecords: 'Записи допусков Relay',
  connections: 'Соединения Relay', queueBytes: 'Размер очереди Relay, байт', attachmentBytes: 'Объём вложений Relay, байт',
};
const eventLabels = {
  started: 'Запуски Relay', maintenanceFailure: 'Сбои обслуживания Relay', authorityUncertain: 'Сбои проверки полномочий Relay',
  quotaDenied: 'Отказы по квоте Relay', authDenied: 'Отказы в доступе Relay', authRateDenied: 'Ограничения частоты подтверждений Relay',
  requestRateDenied: 'Ограничения частоты запросов Relay', busy: 'Ответы о занятости Relay', grantIssued: 'Выданные допуски Relay',
  grantRevoked: 'Отозванные допуски Relay', ingressConstrained: 'Ограничения приёма Relay', ingressRecovered: 'Восстановления приёма Relay',
};
const modeLabels = { running: 'Приём включён', 'paused-ingress': 'Приём приостановлен', stopped: 'Остановлен', disabled: 'Отключён' };
const healthLabels = { unknown: 'Не измерено', healthy: 'Работает', degraded: 'Работа нарушена', quarantined: 'В карантине' };
const pressureLabels = { unknown: 'Не измерено', normal: 'В пределах лимитов', constrained: 'Приём ограничен', 'over-limit': 'Лимит превышен' };
const diskLabels = { unknown: 'Не измерено', normal: 'Места достаточно', low: 'Мало места на диске Relay' };
const brokerLabels = { unknown: 'Не измерено', observed: 'Брокер ответил', failed: 'Не удалось получить состояние брокера Relay' };

type Health = {
  observedAtMs: number;
  desiredMode: keyof typeof modeLabels;
  appliedMode: keyof typeof modeLabels | null;
  health: keyof typeof healthLabels;
  pressure: keyof typeof pressureLabels;
  diskPressure: keyof typeof diskLabels;
  brokerObservation: keyof typeof brokerLabels;
  metrics: Partial<Record<keyof typeof metricLabels, { value: number; limit?: number }>>;
};
type Audit = { observedAtMs: number; coverageStartedAtMs: number; earlierWindowsUnavailable: boolean;
  windows: Array<{ startMs: number; partial: boolean; counts: Partial<Record<keyof typeof eventLabels, number>> }> };

type ObservationName = 'health' | 'audit';

export function ProtectedRelayObservations({ serverId, kind }: { serverId: string; kind: ObservationName }) {
  const language = useLanguage();
  const [sample, setSample] = useState<Health | Audit>();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const active = useRef<object | undefined>(undefined);

  const refresh = useCallback(async () => {
    if (active.current) return;
    const request = {};
    active.current = request;
    setBusy(true);
    setSample(undefined);
    setError('');
    try {
      const measured = await membership<Health | Audit>('relay.operator.' + kind, { serverId });
      if (active.current === request) setSample(measured);
    } catch (failure) {
      if (active.current === request) setError((failure as Error).message);
    } finally {
      if (active.current === request) {
        active.current = undefined;
        setBusy(false);
      }
    }
  }, [kind, serverId]);
  useEffect(() => {
    void refresh();
    return () => { active.current = undefined; };
  }, [refresh]);

  const date = (value: number) => new Date(value).toLocaleString(language);
  const number = (value: number) => value.toLocaleString(language);
  return <section className="form-fields" aria-label={t(kind === 'health' ? 'Состояние Relay' : 'Аудит Relay')} aria-busy={busy}>
    <div><Button disabled={busy} onClick={() => void refresh()}>{t('Обновить показания Relay')}</Button></div>
    {busy && <p role="status">{t('Загрузка…')}</p>}
    {error && <p role="alert" className="text-error">{error}</p>}
    {sample && <p>{t('Измерено {0}', date(sample.observedAtMs))}</p>}
    {sample && 'metrics' in sample && <>
      <dl className="form-fields">
        <div><dt>{t('Заданный режим Relay')}</dt><dd>{t(modeLabels[sample.desiredMode])}</dd></div>
        <div><dt>{t('Фактический режим Relay')}</dt><dd>{t(sample.appliedMode ? modeLabels[sample.appliedMode] : 'Не измерено')}</dd></div>
        <div><dt>{t('Работоспособность Relay')}</dt><dd>{t(healthLabels[sample.health])}</dd></div>
        <div><dt>{t('Нагрузка Relay')}</dt><dd>{t(pressureLabels[sample.pressure])}</dd></div>
        <div><dt>{t('Диск Relay')}</dt><dd role={sample.diskPressure === 'low' ? 'status' : undefined}>{t(diskLabels[sample.diskPressure])}</dd></div>
        <div><dt>{t('Брокер Relay')}</dt><dd role={sample.brokerObservation === 'failed' ? 'status' : undefined}>{t(brokerLabels[sample.brokerObservation])}</dd></div>
      </dl>
      <dl className="form-fields">
        {(Object.keys(metricLabels) as Array<keyof typeof metricLabels>).map(name => {
          const metric = sample.metrics[name];
          if (!metric) return null;
          const limit = metric.limit;
          const warning = limit !== undefined && metric.value >= limit;
          return <div key={name}><dt>{t(metricLabels[name])}</dt><dd>
            {limit === undefined ? number(metric.value) : t('{0} из {1}', number(metric.value), number(limit))}
            {warning && <span role="status"> · {t(metric.value === limit ? 'Достигнут лимит' : 'Лимит превышен')}</span>}
          </dd></div>;
        })}
      </dl>
    </>}
    {sample && 'windows' in sample && <>
      <p>{t('Учёт событий Relay начат {0}', date(sample.coverageStartedAtMs))}</p>
      {sample.earlierWindowsUnavailable && <p>{t('Более ранние минутные интервалы недоступны.')}</p>}
      <ol className="protected-audit-entries">
        {sample.windows.map(window => <li key={window.startMs}>
          <strong>{t('Минута с {0}', date(window.startMs))}{window.partial && ` · ${t('Неполный интервал')}`}</strong>
          {Object.keys(window.counts).length
            ? <dl>{(Object.keys(eventLabels) as Array<keyof typeof eventLabels>).map(name => {
              const count = window.counts[name];
              return count === undefined ? null : <div key={name}><dt>{t(eventLabels[name])}</dt><dd>{number(count)}</dd></div>;
            })}</dl>
            : <span>{t('За указанный интервал события Relay не зарегистрированы.')}</span>}
        </li>)}
      </ol>
    </>}
  </section>;
}
