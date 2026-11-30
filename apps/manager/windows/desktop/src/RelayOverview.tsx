import {useEffect, useRef, useState} from 'react';

type Checkpoint = {id: string; generation: string};
type ConfirmedCheckpoint = Checkpoint & {recordedAtMs: number};
type RelayOverview = {
  hostState: 'not-installed' | 'not-configured' | 'unavailable' | 'quarantined' | 'transition' | 'checkpoint';
  recovery: {available: boolean; current: Checkpoint | null; lastConfirmed: ConfirmedCheckpoint | null};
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
      </section>
      <section className="card" aria-labelledby="relay-host-heading">
        <h2 id="relay-host-heading">{t('relayHostRecord')}</h2>
        <p role="status">{t(hostStatus)}</p>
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
