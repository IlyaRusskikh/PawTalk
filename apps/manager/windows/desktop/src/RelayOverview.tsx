import {Fragment, useEffect, useRef, useState} from 'react';
import {RelayWarningSettings, relayWarningValues, type RelayWarningValues} from './RelayWarningSettings';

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
const modeLabels = {
  running: 'relayModeRunning', 'paused-ingress': 'relayModePaused', stopped: 'relayModeStopped', disabled: 'relayModeDisabled',
};
const healthLabels = {healthy: 'relayHealthHealthy', degraded: 'relayHealthDegraded', quarantined: 'relayHealthQuarantined'};
const pressureLabels = {normal: 'relayPressureNormal', constrained: 'relayPressureConstrained', 'over-limit': 'relayOverLimit'};
type RelayMode = keyof typeof modeLabels;
type RuntimeState = {
  desiredMode: RelayMode;
  appliedMode: RelayMode | null;
  health: keyof typeof healthLabels | 'unknown';
  pressure: keyof typeof pressureLabels | 'unknown';
  reason?: string;
};
type DiskObservation = {observedAtMs: number; expiresAtMs: number; freeBytes: number; minimum: number; recovery: number};
type RuntimeObservation = {
  observedAtMs: number;
  metrics: Partial<Record<MetricName, {value: number; limit?: number}>>;
  state?: RuntimeState;
  disk?: DiskObservation;
};

function runtimeLabel(labels: Readonly<Record<string, string>>, value: unknown) {
  return typeof value === 'string' && Object.hasOwn(labels, value) ? labels[value] : undefined;
}
const runtimeObservationLifetimeMs = 5000;
type RelayOverview = {
  hostState: 'not-installed' | 'not-configured' | 'unavailable' | 'quarantined' | 'transition' | 'checkpoint';
  recovery: {available: boolean; current: Checkpoint | null; lastConfirmed: ConfirmedCheckpoint | null};
  runtimeObservation?: RuntimeObservation;
  warningSettings?: RelayWarningValues | null;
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

function nearWarningThreshold(value: number, limit: number | undefined, percent: number) {
  return percent > 0 && limit !== undefined && value < limit && BigInt(value) * 100n >= BigInt(limit) * BigInt(percent);
}

export function RelayOverviewPage({communityStatus, blocked, language, t, openDiagnostics}: Props) {
  const [snapshot, setSnapshot] = useState<RelayOverview | null>(null);
  const [lastConfirmed, setLastConfirmed] = useState<ConfirmedCheckpoint | null>(null);
  const [attemptedAt, setAttemptedAt] = useState<Date | null>(null);
  const [request, setRequest] = useState<'idle' | 'reading' | 'ready' | 'failed'>('idle');
  const [expiresAt, setExpiresAt] = useState<number | null>(null);
  const [diskExpiresAt, setDiskExpiresAt] = useState<number | null>(null);
  const [warningSettingsRead, setWarningSettingsRead] = useState(0);
  const [warningSaved, setWarningSaved] = useState(false);
  const requestId = useRef(0);

  async function refresh() {
    const id = ++requestId.current;
    setAttemptedAt(new Date());
    setRequest('reading');
    setWarningSaved(false);
    try {
      const result: RelayOverview = await window.manager.perform('relay-overview');
      if (!Object.hasOwn(hostStatusKeys, result?.hostState) || typeof result?.recovery?.available !== 'boolean') {
        throw new Error('invalid Relay overview');
      }
      if (id !== requestId.current) return;
      setSnapshot(result);
      setWarningSettingsRead(id);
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
  const offeredDisk = observation?.disk;
  const disk = offeredDisk && observation && [offeredDisk.observedAtMs, offeredDisk.expiresAtMs, offeredDisk.freeBytes,
    offeredDisk.minimum, offeredDisk.recovery].every(Number.isSafeInteger) && offeredDisk.observedAtMs > 0 &&
    offeredDisk.observedAtMs <= observation.observedAtMs && offeredDisk.freeBytes >= 0 && offeredDisk.minimum > 0 &&
    offeredDisk.recovery > offeredDisk.minimum && offeredDisk.expiresAtMs > offeredDisk.observedAtMs &&
    offeredDisk.expiresAtMs - offeredDisk.observedAtMs <= 90_000 ? offeredDisk : undefined;
  useEffect(() => {
    setDiskExpiresAt(null);
    if (!disk) return;
    const remaining = disk.expiresAtMs - Date.now();
    if (remaining <= 0) return;
    setDiskExpiresAt(disk.expiresAtMs);
    const timeout = window.setTimeout(() => setDiskExpiresAt(null), remaining);
    return () => window.clearTimeout(timeout);
  }, [disk]);
  const fresh = observation && expiresAt === observation.observedAtMs + runtimeObservationLifetimeMs && Date.now() < expiresAt
    ? observation : undefined;
  const metrics = fresh ?
    (Object.keys(metricLabels) as MetricName[]).map(name => {
      const metric = fresh.metrics?.[name];
      if (!metric || !Number.isSafeInteger(metric.value) || metric.value < 0 ||
          (metric.limit !== undefined && (!Number.isSafeInteger(metric.limit) || metric.limit < 0))) return null;
      return {name, value: metric.value, limit: metric.limit};
    }).filter(metric => metric !== null) : [];
  const currentDisk = fresh && disk && diskExpiresAt === disk.expiresAtMs && Date.now() < disk.expiresAtMs
    ? disk : undefined;
  const runtime = fresh?.state;
  const desired = runtimeLabel(modeLabels, runtime?.desiredMode);
  const applied = desired ? runtimeLabel(modeLabels, runtime?.appliedMode) : undefined;
  const health = desired ? runtimeLabel(healthLabels, runtime?.health) : undefined;
  const pressure = desired ? runtimeLabel(pressureLabels, runtime?.pressure) : undefined;
  const offeredWarningSettings = snapshot !== null && Object.hasOwn(snapshot, 'warningSettings');
  const warningSettings = relayWarningValues(snapshot?.warningSettings);
  const warningKeys: string[] = [];
  if (runtime?.health === 'degraded' && runtime.reason === 'broker') warningKeys.push('relayWarningBroker');
  if (runtime?.pressure === 'constrained') warningKeys.push('relayWarningPressure');
  if (fresh && warningSettings) {
    if (metrics.some(({name, value, limit}) => (name === 'profiles' || name === 'externalProfiles') &&
        nearWarningThreshold(value, limit, warningSettings.profilePercent))) {
      warningKeys.push('relayWarningProfiles');
    }
    if (metrics.some(({name, value, limit}) => ['connections', 'queueBytes', 'attachmentBytes'].includes(name) &&
        nearWarningThreshold(value, limit, warningSettings.loadPercent))) {
      warningKeys.push('relayWarningLoad');
    }
    if (currentDisk && currentDisk.minimum < currentDisk.freeBytes &&
        currentDisk.freeBytes <= warningSettings.diskFreeMiB * 2 ** 20) {
      warningKeys.push('relayWarningDisk');
    }
  }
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
          <dt>{t('relayRuntimeGoal')}</dt><dd>{t(desired ?? 'relayModeUnconfirmed')}</dd>
          <dt>{t('relayRuntimeApplied')}</dt><dd>{t(applied ?? 'relayModeUnconfirmed')}</dd>
          {desired && fresh && <><dt>{t('relayModeObservedAt')}</dt>
            <dd><time dateTime={new Date(fresh.observedAtMs).toISOString()}>
              {new Intl.DateTimeFormat(language, {timeStyle: 'medium'}).format(fresh.observedAtMs)}
            </time></dd></>}
          {health && <><dt>{t('relayRuntimeHealth')}</dt><dd>{t(health)}</dd></>}
          {pressure && <><dt>{t('relayRuntimePressure')}</dt><dd>{t(pressure)}</dd></>}
          <dt>{t('relayDelivery')}</dt><dd>{t('relayDeliveryUnconfirmed')}</dd>
        </dl>
        {warningKeys.length > 0 && <p className="relay-warning-summary" role="status">
          <strong>{t('relayWarningSummary')}</strong> {warningKeys.map(t).join(' · ')}
        </p>}
        <p>{t('relayControlsUnavailable')}</p>
        {record?.hostState === 'checkpoint' && (fresh && (metrics.length || currentDisk) ? <>
          <h3>{t('relayRuntimeCounters')}</h3>
          <dl className="relay-facts">
            <dt>{t('relayObservedAt')}</dt>
            <dd><time dateTime={new Date(fresh.observedAtMs).toISOString()}>{new Intl.DateTimeFormat(language, {timeStyle: 'medium'}).format(fresh.observedAtMs)}</time></dd>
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
            {currentDisk && <>
              <dt>{t('relayDiskObservedAt')}</dt>
              <dd><time dateTime={new Date(currentDisk.observedAtMs).toISOString()}>
                {new Intl.DateTimeFormat(language, {timeStyle: 'medium'}).format(currentDisk.observedAtMs)}
              </time></dd>
              <dt>{t('relayDiskFree')}</dt>
              <dd>{currentDisk.freeBytes}
                {currentDisk.freeBytes <= currentDisk.minimum && <span className="relay-capacity-warning" data-capacity-state="disk-low">
                  {t('relayDiskLow')}
                </span>}
              </dd>
              <dt>{t('relayDiskMinimum')}</dt><dd>{currentDisk.minimum}</dd>
              <dt>{t('relayDiskRecovery')}</dt><dd>{currentDisk.recovery}</dd>
            </>}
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
          {!currentDisk && <p>{t('relayDiskUnavailable')}</p>}
        </details>
        {offeredWarningSettings && <details className="relay-capacity-reference relay-warning-preferences">
          <summary>{t('relayWarningSettings')}</summary>
          <p>{t('relayWarningSettingsScope')}</p>
          {warningSettings && request !== 'failed' ? <RelayWarningSettings key={warningSettingsRead}
            values={warningSettings} blocked={blocked || request !== 'ready'} t={t} onSaved={values => {
              setSnapshot(currentSnapshot => currentSnapshot && {...currentSnapshot, warningSettings: values});
              setWarningSaved(true);
            }} /> : <p>{t('relayWarningSettingsUnavailable')}</p>}
          {warningSaved && <p role="status">{t('relayWarningSettingsSaved')}</p>}
        </details>}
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
