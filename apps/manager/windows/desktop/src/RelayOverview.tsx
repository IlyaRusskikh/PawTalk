import {Fragment, useCallback, useEffect, useRef, useState} from 'react';
import {RelayOperationsJournal} from './RelayOperationsJournal';
import {RelayWarningSettings, relayWarningValues, type RelayWarningValues} from './RelayWarningSettings';
import {relayGuidanceDetails} from './RelayGuidance';

type Checkpoint = {id: string; generation: string};
type ConfirmedCheckpoint = Checkpoint & {recordedAtMs: number};
const metricLabels = {
  profiles: 'relayMetricProfiles', externalProfiles: 'relayMetricExternalProfiles', grantRecords: 'relayMetricGrantRecords',
  connections: 'relayMetricConnections', queueBytes: 'relayMetricQueueBytes', attachmentBytes: 'relayMetricAttachmentBytes',
};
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
const relayRefreshIntervalMs = 4000;
const relayRefreshMaxDelayMs = 30000;
type IntakeControl = {action: 'pause' | 'resume'; runtimeId: string; headToken: string};
const runtimeIdentity = /^[a-f0-9]{32}$/;
const headToken = /^[a-f0-9]{64}$/;

type ResetProgress = {status: 'none'} | {status: 'pending' | 'completed'; proposal: string; operation: string; generation: string};
type ResetProposal = {proposal: string; previousGeneration: string; mode: 'new' | 'resume'};

function resetProgress(value: unknown): ResetProgress | null {
  if (!value || typeof value !== 'object') return null;
  const record = value as Record<string, unknown>;
  if (record.status === 'none' && Object.keys(record).length === 1) return {status: 'none'};
  if ((record.status !== 'pending' && record.status !== 'completed') || Object.keys(record).length !== 4 ||
      typeof record.proposal !== 'string' || !headToken.test(record.proposal) ||
      typeof record.operation !== 'string' || !headToken.test(record.operation) ||
      typeof record.generation !== 'string' || !headToken.test(record.generation)) return null;
  return record as ResetProgress;
}

function resetProposal(value: unknown): ResetProposal | null {
  if (!value || typeof value !== 'object') return null;
  const record = value as Record<string, unknown>;
  if ((record.mode !== 'new' && record.mode !== 'resume') ||
      typeof record.proposal !== 'string' || !headToken.test(record.proposal) ||
      typeof record.previousGeneration !== 'string' || !headToken.test(record.previousGeneration)) return null;
  return record as ResetProposal;
}

type RelayOverview = {
  hostState: 'not-installed' | 'not-configured' | 'unavailable' | 'quarantined' | 'transition' | 'checkpoint';
  recovery: {available: boolean; current: Checkpoint | null; lastConfirmed: ConfirmedCheckpoint | null};
  runtimeObservation?: RuntimeObservation;
  intakeControl?: IntakeControl;
  warningSettings?: RelayWarningValues | null;
};

type Props = {
  communityStatus: string;
  blocked: boolean;
  language: 'ru' | 'en';
  t(key: string): string;
  openDiagnostics(): void;
  confirmIntake(title: string, body: string, run: () => Promise<void>, details?: string): void;
};

const hostStatusKeys = {
  'not-installed': 'relayServerMissing',
  'not-configured': 'relayNotConfigured',
  unavailable: 'relayRecordUnavailable',
  quarantined: 'relayQuarantined',
  transition: 'relayTransition',
  checkpoint: 'relayCheckpointRecorded',
};

function guidanceKey(record: RelayOverview | null, runtime: RuntimeState | undefined, diskLow: boolean,
  request: 'idle' | 'reading' | 'ready' | 'failed') {
  if (request === 'idle' || request === 'reading') return 'relayGuideReading';
  if (request === 'failed') return 'relayGuideUnconfirmed';
  if (record?.hostState === 'not-installed' || record?.hostState === 'not-configured') return 'relayGuideSetup';
  if (record?.hostState === 'transition') return 'relayGuideTransition';
  if (record?.hostState === 'quarantined' || runtime?.health === 'quarantined') {
    return runtime?.reason === 'unsupported-schema' ? 'relayGuideCompatibility' : 'relayGuideQuarantine';
  }
  if (runtime?.health === 'degraded' && runtime.reason === 'broker') return 'relayGuideBroker';
  if (diskLow || runtime?.health === 'degraded' && runtime.reason === 'disk-pressure') return 'relayGuideDisk';
  if (runtime?.health === 'degraded' && runtime.reason === 'recovering') return 'relayGuideTransition';
  if (runtime?.pressure === 'constrained' || runtime?.pressure === 'over-limit') return 'relayGuidePressure';
  if (!runtimeLabel(modeLabels, runtime?.appliedMode) || runtime?.health !== 'healthy') return 'relayGuideUnconfirmed';
  if (runtime.appliedMode !== runtime.desiredMode) return 'relayGuideTransition';
  if (runtime.appliedMode === 'paused-ingress') return 'relayGuidePaused';
  if (runtime.appliedMode === 'stopped' || runtime.appliedMode === 'disabled') return 'relayGuideStopped';
  return 'relayGuideRunning';
}

function nearWarningThreshold(value: number, limit: number | undefined, percent: number) {
  return percent > 0 && limit !== undefined && value < limit && BigInt(value) * 100n >= BigInt(limit) * BigInt(percent);
}

export function RelayOverviewPage({communityStatus, blocked, language, t, openDiagnostics, confirmIntake}: Props) {
  const [intakeResult, setIntakeResult] = useState<'idle' | 'pending' | 'paused' | 'resumed' | 'unconfirmed'>('idle');
  const [resetState, setResetState] = useState<'idle' | 'reviewing' | 'running' | 'completed' | 'pending' | 'unavailable'>('idle');
  const [snapshot, setSnapshot] = useState<RelayOverview | null>(null);
  const [lastConfirmed, setLastConfirmed] = useState<ConfirmedCheckpoint | null>(null);
  const [attemptedAt, setAttemptedAt] = useState<Date | null>(null);
  const [request, setRequest] = useState<'idle' | 'reading' | 'ready' | 'failed'>('idle');
  const [expiresAt, setExpiresAt] = useState<number | null>(null);
  const [diskExpiresAt, setDiskExpiresAt] = useState<number | null>(null);
  const [warningSettingsRead, setWarningSettingsRead] = useState(0);
  const [warningPreferences, setWarningPreferences] = useState<RelayWarningValues | null>();
  const [warningSaved, setWarningSaved] = useState(false);
  const [lastRead, setLastRead] = useState<{id: number; delay: number} | null>(null);
  const [warningEditorOpen, setWarningEditorOpen] = useState(false);
  const [visible, setVisible] = useState(() => document.visibilityState === 'visible');
  const warningEditor = useRef<HTMLDetailsElement>(null);
  const journal = useRef<HTMLDetailsElement>(null);
  const requestId = useRef(0);
  const reading = useRef(false);
  const readingInBackground = useRef(false);

  const refresh = useCallback(async (background = false) => {
    if (reading.current) return;
    reading.current = true;
    readingInBackground.current = background;
    const id = ++requestId.current;
    setAttemptedAt(new Date());
    if (!background) {
      setRequest('reading');
      setWarningSaved(false);
    }
    let needsBackoff = true;
    try {
      const result: RelayOverview = await window.manager.perform('relay-overview');
      if (!Object.hasOwn(hostStatusKeys, result?.hostState) || typeof result?.recovery?.available !== 'boolean') {
        throw new Error('invalid Relay overview');
      }
      if (id !== requestId.current) return;
      if (background && warningEditor.current?.open) return;
      setSnapshot(result);
      if (!background) {
        setWarningSettingsRead(id);
        const hasWarningPreferences = Object.hasOwn(result, 'warningSettings');
        setWarningPreferences(hasWarningPreferences ? relayWarningValues(result.warningSettings) : undefined);
        if (!hasWarningPreferences) setWarningEditorOpen(false);
      }
      if (result.hostState !== 'unavailable' && result.recovery.available) {
        setLastConfirmed(result.recovery.lastConfirmed);
      }
      needsBackoff = result.hostState === 'unavailable' ||
        (result.hostState === 'checkpoint' && !result.runtimeObservation);
      setRequest('ready');
    } catch {
      if (id === requestId.current && (!background || !warningEditor.current?.open)) setRequest('failed');
    } finally {
      reading.current = false;
      readingInBackground.current = false;
      if (id === requestId.current) {
        setLastRead(previous => ({id, delay: needsBackoff
          ? Math.min((previous?.delay ?? relayRefreshIntervalMs) * 2, relayRefreshMaxDelayMs)
          : relayRefreshIntervalMs}));
      }
    }
  }, []);

  useEffect(() => {
    return () => { requestId.current++; };
  }, []);
  useEffect(() => {
    if (!blocked && request === 'idle') void refresh();
  }, [blocked, refresh, request]);
  useEffect(() => {
    const updateVisibility = () => setVisible(document.visibilityState === 'visible');
    document.addEventListener('visibilitychange', updateVisibility);
    return () => document.removeEventListener('visibilitychange', updateVisibility);
  }, []);
  useEffect(() => {
    if (!lastRead || blocked || !visible || warningEditorOpen || request === 'reading' ||
        (request === 'ready' && (snapshot?.hostState === 'not-installed' || snapshot?.hostState === 'not-configured'))) return;
    const timer = window.setTimeout(() => {
      if (!warningEditor.current?.open && document.visibilityState === 'visible') void refresh(true);
    }, lastRead.delay);
    return () => window.clearTimeout(timer);
  }, [blocked, lastRead, refresh, request, snapshot?.hostState, visible, warningEditorOpen]);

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
  const intake = record?.intakeControl;
  const offeredIntake = fresh && intake && typeof intake.runtimeId === 'string' && runtimeIdentity.test(intake.runtimeId) && !/^0+$/.test(intake.runtimeId) &&
    typeof intake.headToken === 'string' && headToken.test(intake.headToken) && runtime?.desiredMode === runtime?.appliedMode && runtime?.health !== 'quarantined' &&
    (intake.action === 'pause' && runtime?.appliedMode === 'running' ||
      intake.action === 'resume' && runtime?.appliedMode === 'paused-ingress') ? intake : undefined;
  function reviewIntake(control: IntakeControl) {
    const pausing = control.action === 'pause';
    confirmIntake(pausing ? 'relayPauseIntake' : 'relayResumeIntake',
      pausing ? 'relayPauseIntakeBody' : 'relayResumeIntakeBody', async () => {
        setIntakeResult('pending');
        try {
          const result = await window.manager.perform('relay-intake', control);
          const expected = pausing ? 'paused-ingress' : 'running';
          setIntakeResult(result?.runtimeId === control.runtimeId && result?.mode === expected && result?.changed === true
            ? pausing ? 'paused' : 'resumed' : 'unconfirmed');
        } catch { setIntakeResult('unconfirmed'); }
        await refresh();
      });
  }
  async function reviewReset() {
    setResetState('reviewing');
    try {
      const progress = resetProgress(await window.manager.perform('relay-reset-progress'));
      if (!progress) throw new Error('unverified reset progress');
      let proposal: string;
      let operation = '';
      let generation: string;
      if (progress.status === 'pending') {
        proposal = progress.proposal;
        operation = progress.operation;
        generation = progress.generation;
      } else {
        if (record?.hostState !== 'quarantined') {
          setResetState(progress.status === 'completed' ? 'completed' : 'unavailable');
          return;
        }
        const offer = resetProposal(await window.manager.perform('relay-reset-proposal'));
        if (!offer || offer.mode !== 'new' || progress.status === 'completed' &&
            progress.proposal === offer.proposal) throw new Error('unverified reset proposal');
        proposal = offer.proposal;
        generation = offer.previousGeneration;
      }
      const continuing = operation !== '';
      const details = `${t(continuing ? 'relayResetContinueBody' : 'relayResetConfirmBody')}\n\n` +
        `${t('relayResetProposalLabel')}: ${proposal}\n` +
        `${t(continuing ? 'relayResetOperationLabel' : 'relayResetGenerationLabel')}: ${continuing ? operation : generation}`;
      setResetState('idle');
      confirmIntake(continuing ? 'relayResetContinueTitle' : 'relayResetConfirmTitle',
        continuing ? 'relayResetContinueBody' : 'relayResetConfirmBody', async () => {
          setResetState('running');
          try {
            const reply = resetProgress(await window.manager.perform('relay-reset-confirm', {
              action: continuing ? 'continue' : 'confirm', proposal, operation,
            }));
            setResetState(reply && reply.status !== 'none' && reply.proposal === proposal &&
              (operation === '' || reply.operation === operation && reply.generation === generation)
              ? reply.status : 'unavailable');
          } catch { setResetState('unavailable'); }
          await refresh();
        }, details);
    } catch { setResetState('unavailable'); }
  }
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
  const diskLow = currentDisk !== undefined && currentDisk.freeBytes <= currentDisk.minimum;
  const guidance = relayGuidanceDetails({hostState: record?.hostState, request, health: runtime?.health,
    desiredMode: runtime?.desiredMode, appliedMode: runtime?.appliedMode, resetState});

  function openJournal() {
    if (!journal.current) return;
    journal.current.open = true;
    journal.current.querySelector('summary')?.focus();
  }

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
        {offeredIntake ? <button className="secondary" type="button" disabled={blocked || reading.current || intakeResult === 'pending'}
          onClick={() => reviewIntake(offeredIntake)}>
          {t(offeredIntake.action === 'pause' ? 'relayPauseIntake' : 'relayResumeIntake')}
        </button> : <p>{t('relayControlsUnavailable')}</p>}
        {intakeResult !== 'idle' && <p role="status">{t({pending: 'working', paused: 'relayIntakePaused',
          resumed: 'relayIntakeResumed', unconfirmed: 'relayIntakeUnconfirmed'}[intakeResult])}</p>}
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
                {diskLow && <span className="relay-capacity-warning" data-capacity-state="disk-low">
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
          {record?.hostState !== 'checkpoint' || !fresh || !metrics.length ?
            <p>{t('relayRuntimeCountersUnavailable')}</p> :
            <p>{t('relayCapacityEvidenceLocation')}</p>}
          {!metrics.some(metric => metric.name === 'connections') && <p>{t('relayConnectionsUnavailable')}</p>}
          {!currentDisk && <p>{t('relayDiskUnavailable')}</p>}
        </details>
        {warningPreferences !== undefined && <details ref={warningEditor} className="relay-capacity-reference relay-warning-preferences"
          onToggle={event => setWarningEditorOpen(event.currentTarget.open)}>
          <summary>{t('relayWarningSettings')}</summary>
          <p>{t('relayWarningSettingsScope')}</p>
          {warningPreferences && request !== 'failed' ? <RelayWarningSettings key={warningSettingsRead}
            values={warningPreferences} blocked={blocked || request !== 'ready'} t={t} onSaved={values => {
              setWarningPreferences(values);
              setSnapshot(currentSnapshot => currentSnapshot && {...currentSnapshot, warningSettings: values});
              setWarningSaved(true);
            }} /> : <p>{t('relayWarningSettingsUnavailable')}</p>}
          {warningSaved && <p role="status">{t('relayWarningSettingsSaved')}</p>}
        </details>}
      </section>
      <section className="card" aria-labelledby="relay-host-heading">
        <h2 id="relay-host-heading">{t('relayHostRecord')}</h2>
        <p role="status">{t(hostStatus)}</p>
        {(record?.hostState === 'quarantined' || record?.hostState === 'transition') && <div className="relay-actions">
          <button type="button" className="secondary" disabled={blocked || resetState === 'reviewing' || resetState === 'running'}
            onClick={() => void reviewReset()}>{t('relayResetReview')}</button>
          {resetState !== 'idle' && <p role="status">{t('relayResetStatus' + resetState[0].toUpperCase() + resetState.slice(1))}</p>}
        </div>}
        {attemptedAt && <dl className="relay-facts">
          <dt>{t('relayAttemptedAt')}</dt>
          <dd><time dateTime={attemptedAt.toISOString()}>{new Intl.DateTimeFormat(language, {dateStyle: 'medium', timeStyle: 'medium'}).format(attemptedAt)}</time></dd>
        </dl>}
        <h3 id="relay-guidance-heading">{t('relayGuidance')}</h3>
        <dl className="relay-facts" aria-labelledby="relay-guidance-heading">
          <dt>{t('relayParticipation')}</dt><dd>{t(guidance.participation)}</dd>
          <dt>{t('relaySystemAction')}</dt><dd>{t(guidance.system)}</dd>
          <dt>{t('relayNextStep')}</dt><dd><span role="status">{t(guidanceKey(record, runtime, diskLow, request))}</span></dd>
          <dt>{t('relayExpectedResult')}</dt><dd>{t(guidance.expected)}</dd>
        </dl>
        <div className="modal-actions relay-actions">
          <button type="button" className="secondary"
            disabled={(blocked && !readingInBackground.current) || request === 'reading'}
            aria-disabled={blocked || request === 'reading' || readingInBackground.current} onClick={() => {
              if (!blocked && request !== 'reading') void refresh();
            }}>
            {t('refresh')}
          </button>
          <button type="button" className="secondary" onClick={openDiagnostics}>{t('relayOpenDiagnostics')}</button>
          <button type="button" className="secondary" aria-controls="relay-operation-journal" onClick={openJournal}>
            {t('relayOpenJournal')}
          </button>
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
      <RelayOperationsJournal panel={journal} blocked={blocked} language={language} t={t} />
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
