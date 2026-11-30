import {Fragment, useEffect, useRef, useState} from 'react';

type Checkpoint = {id: string; generation: string};
type ConfirmedCheckpoint = Checkpoint & {recordedAtMs: number};
const metricLabels = {
  profiles: 'relayMetricProfiles', externalProfiles: 'relayMetricExternalProfiles', grantRecords: 'relayMetricGrantRecords',
  connections: 'relayMetricConnections', queueBytes: 'relayMetricQueueBytes', attachmentBytes: 'relayMetricAttachmentBytes',
};
const capacityReference = [
  {label: 'relayPresetProfiles', values: [50, 200, 1000]},
  {label: 'relayPresetConnections', values: [25, 100, 500]},
  {label: 'relayPresetAttachments', values: [2, 10, 50]},
  {label: 'relayPresetQueue', values: [128, 512, 2048]},
  {label: 'relayPresetRetention', values: [14, 30, 30]},
];
type MetricName = keyof typeof metricLabels;
type RuntimeObservation = {observedAtMs: number; metrics: Partial<Record<MetricName, {value: number; limit?: number}>>};
const runtimeObservationLifetimeMs = 5000;
type RelayOverview = {
  hostState: 'not-installed' | 'not-configured' | 'unavailable' | 'quarantined' | 'transition' | 'checkpoint';
  recovery: {available: boolean; current: Checkpoint | null; lastConfirmed: ConfirmedCheckpoint | null};
  runtimeObservation?: RuntimeObservation;
};

type Props = {
  communityStatus: string;
  blocked: boolean;
  language: 'ru' | 'en';
  t(key: string): string;
  openDiagnostics(): void;
};

const hostStatusKeys = {
  'not-installed': 'relayServerMissing',
  'not-configured': 'relayNotConfigured',
  unavailable: 'relayRecordUnavailable',
  quarantined: 'relayQuarantined',
  transition: 'relayTransition',
  checkpoint: 'relayCheckpointRecorded',
};

export function RelayOverviewPage({communityStatus, blocked, language, t, openDiagnostics}: Props) {
  const [snapshot, setSnapshot] = useState<RelayOverview | null>(null);
  const [lastConfirmed, setLastConfirmed] = useState<ConfirmedCheckpoint | null>(null);
  const [attemptedAt, setAttemptedAt] = useState<Date | null>(null);
  const [request, setRequest] = useState<'idle' | 'reading' | 'ready' | 'failed'>('idle');
  const [expiresAt, setExpiresAt] = useState<number | null>(null);
  const requestId = useRef(0);

  async function refresh() {
    const id = ++requestId.current;
    setAttemptedAt(new Date());
    setRequest('reading');
    try {
      const result: RelayOverview = await window.manager.perform('relay-overview');
      if (!Object.hasOwn(hostStatusKeys, result?.hostState) || typeof result?.recovery?.available !== 'boolean') {
        throw new Error('invalid Relay overview');
      }
      if (id !== requestId.current) return;
      setSnapshot(result);
      if (result.hostState !== 'unavailable' && result.recovery.available) {
        setLastConfirmed(result.recovery.lastConfirmed);
      }
      setRequest('ready');
    } catch {
      if (id === requestId.current) setRequest('failed');
    }
  }

  useEffect(() => {
    return () => { requestId.current++; };
  }, []);
  useEffect(() => {
    if (!blocked && request === 'idle') void refresh();
  }, [blocked, request]);

  const record = request === 'ready' && snapshot?.hostState !== 'unavailable' ? snapshot : null;
  const observation = record?.hostState === 'checkpoint' ? record.runtimeObservation : undefined;
  useEffect(() => {
    setExpiresAt(null);
    if (!observation || !Number.isSafeInteger(observation.observedAtMs)) return;
    const now = Date.now();
    const expiry = observation.observedAtMs + runtimeObservationLifetimeMs;
    if (observation.observedAtMs > now || expiry <= now) return;
    setExpiresAt(expiry);
    const timeout = window.setTimeout(() => setExpiresAt(null), expiry - now);
    return () => window.clearTimeout(timeout);
  }, [observation]);
  const metrics = observation && expiresAt === observation.observedAtMs + runtimeObservationLifetimeMs && Date.now() < expiresAt ?
    (Object.keys(metricLabels) as MetricName[]).map(name => {
      const metric = observation.metrics?.[name];
      if (!metric || !Number.isSafeInteger(metric.value) || metric.value < 0 ||
          (metric.limit !== undefined && (!Number.isSafeInteger(metric.limit) || metric.limit < 0))) return null;
      return {name, value: metric.value, limit: metric.limit};
    }).filter(metric => metric !== null) : [];
  const hostStatus = request === 'idle' ? 'relayWaiting' : request === 'reading' ? 'relayReading' :
    record ? hostStatusKeys[record.hostState] : 'relayRecordUnavailable';
  const current = record?.recovery.available ? record.recovery.current : null;
  const outcomeMatches = current !== null && lastConfirmed?.id === current.id && lastConfirmed.generation === current.generation;

  return (
    <div className="page-stack relay-overview">
      <section className="card" aria-labelledby="relay-service-heading">
        <h2 id="relay-service-heading">{t('relayServices')}</h2>
        <dl className="relay-facts">
          <dt>Community</dt><dd>{communityStatus}</dd>
          <dt>{t('relayDelivery')}</dt><dd>{t('relayDeliveryUnconfirmed')}</dd>
        </dl>
        {record?.hostState === 'checkpoint' && (observation && metrics.length ? <>
          <h3>{t('relayRuntimeCounters')}</h3>
          <dl className="relay-facts">
            <dt>{t('relayObservedAt')}</dt>
            <dd><time dateTime={new Date(observation.observedAtMs).toISOString()}>{new Intl.DateTimeFormat(language, {timeStyle: 'medium'}).format(observation.observedAtMs)}</time></dd>
            {metrics.map(({name, value, limit}) => {
              const capacity = name !== 'grantRecords' && limit !== undefined && value >= limit
                ? (value > limit ? 'over-limit' : 'at-limit') : null;
              return <Fragment key={name}>
                <dt>{t(metricLabels[name])}</dt>
                <dd>{value}{limit !== undefined && ` / ${limit}`}
                  {capacity && <span className="relay-capacity-warning" data-capacity-state={capacity}>
                    {t(capacity === 'over-limit' ? 'relayOverLimit' : 'relayAtLimit')}
                  </span>}
                </dd>
              </Fragment>;
            })}
          </dl>
        </> : <p>{t('relayRuntimeCountersUnavailable')}</p>)}
        <details className="relay-capacity-reference">
          <summary>{t('relayCapacityReference')}</summary>
          <p>{t('relayCapacityPlanning')}</p>
          <table>
            <caption className="sr-only">{t('relayCapacityReference')}</caption>
            <thead>
              <tr><td></td>{['relayPresetHome', 'relayPresetStandard', 'relayPresetExtended'].map(name =>
                <th scope="col" key={name}>{t(name)}</th>)}</tr>
            </thead>
            <tbody>
              {capacityReference.map(({label, values}) =>
                <tr key={label}>
                  <th scope="row">{t(label)}</th>
                  {values.map((value, index) => <td key={index}>{value}</td>)}
                </tr>)}
            </tbody>
          </table>
          {!metrics.some(metric => metric.name === 'connections') && <p>{t('relayConnectionsUnavailable')}</p>}
          <p>{t('relayDiskUnavailable')}</p>
        </details>
      </section>
      <section className="card" aria-labelledby="relay-host-heading">
        <h2 id="relay-host-heading">{t('relayHostRecord')}</h2>
        <p role="status">{t(hostStatus)}</p>
        {record?.hostState === 'quarantined' && <p>{t('relayGenerationResetUnavailable')}</p>}
        {attemptedAt && <dl className="relay-facts">
          <dt>{t('relayAttemptedAt')}</dt>
          <dd><time dateTime={attemptedAt.toISOString()}>{new Intl.DateTimeFormat(language, {dateStyle: 'medium', timeStyle: 'medium'}).format(attemptedAt)}</time></dd>
        </dl>}
        <div className="modal-actions relay-actions">
          <button type="button" className="secondary" disabled={blocked || request === 'reading'} onClick={() => void refresh()}>
            {t('refresh')}
          </button>
          <button type="button" className="secondary" onClick={openDiagnostics}>{t('relayOpenDiagnostics')}</button>
        </div>
      </section>
      <section className="card" aria-labelledby="relay-operations-heading">
        <h2 id="relay-operations-heading">{t('relayRecovery')}</h2>
        <h3>{t('relayCurrentRecord')}</h3>
        {current ? <>
          <p>{t(outcomeMatches ? 'relayCurrentOutcomeRecorded' : 'relayCurrentOutcomeUnconfirmed')}</p>
          <CheckpointDetails checkpoint={current} language={language} t={t} />
        </> :
          <p>{t(record?.recovery.available ? 'relayNoCurrentRecord' : 'relayRecoveryUnavailable')}</p>}
        <h3>{t('relayLastConfirmed')}</h3>
        {lastConfirmed ? <>
          {!outcomeMatches && <p>{t(record?.recovery.available ? 'relayHistoricalRecord' : 'relayStaleRecord')}</p>}
          <CheckpointDetails checkpoint={lastConfirmed} language={language} t={t} />
        </> : <p>{t(record?.recovery.available ? 'relayNoHistory' : 'relayRecoveryUnavailable')}</p>}
      </section>
    </div>
  );
}

function CheckpointDetails({checkpoint, language, t}: {
  checkpoint: Checkpoint | ConfirmedCheckpoint;
  language: Props['language'];
  t: Props['t'];
}) {
  const recordedAt = 'recordedAtMs' in checkpoint && Number.isFinite(checkpoint.recordedAtMs)
    ? new Date(checkpoint.recordedAtMs) : null;
  return (
    <dl className="relay-facts">
      <dt>{t('relayCheckpointId')}</dt><dd><code>{checkpoint.id}</code></dd>
      <dt>{t('relayGeneration')}</dt><dd><code>{checkpoint.generation}</code></dd>
      {recordedAt && !Number.isNaN(recordedAt.valueOf()) && <>
        <dt>{t('relayRecordedAt')}</dt>
        <dd><time dateTime={recordedAt.toISOString()}>{new Intl.DateTimeFormat(language, {dateStyle: 'medium', timeStyle: 'short'}).format(recordedAt)}</time></dd>
      </>}
    </dl>
  );
}
