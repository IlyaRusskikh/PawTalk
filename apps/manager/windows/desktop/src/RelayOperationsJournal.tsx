import {useCallback, useEffect, useRef, useState, type RefObject} from 'react';

const eventLabels = {
  started: 'relayEventStarted', maintenanceFailure: 'relayEventMaintenanceFailure',
  authorityUncertain: 'relayEventAuthorityUncertain', quotaDenied: 'relayEventQuotaDenied',
  authDenied: 'relayEventAuthDenied', authRateDenied: 'relayEventAuthRateDenied',
  requestRateDenied: 'relayEventRequestRateDenied', busy: 'relayEventBusy',
  grantIssued: 'relayEventGrantIssued', grantRevoked: 'relayEventGrantRevoked',
  ingressConstrained: 'relayEventIngressConstrained', ingressRecovered: 'relayEventIngressRecovered',
};

type JournalWindow = {
  startMs: number;
  partial: boolean;
  gapBefore: boolean;
  counts: Record<string, number>;
};
type JournalReport = {currentObservation: 'collected' | 'unavailable'; windows: JournalWindow[]};

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function decodeReport(value: unknown): JournalReport {
  if (!object(value) || (value.currentObservation !== 'collected' && value.currentObservation !== 'unavailable') ||
      !Array.isArray(value.windows) || value.windows.length > 50) throw new Error('Invalid Relay journal');
  let previous = 0;
  const windows = value.windows.map((entry: unknown): JournalWindow => {
    if (!object(entry) || typeof entry.startMs !== 'number' || !Number.isSafeInteger(entry.startMs) ||
        entry.startMs < 60_000 || entry.startMs % 60_000 !== 0 || !Number.isFinite(new Date(entry.startMs).valueOf()) ||
        entry.startMs < previous || typeof entry.partial !== 'boolean' || typeof entry.gapBefore !== 'boolean' ||
        !object(entry.counts)) throw new Error('Invalid Relay journal window');
    const counts: Record<string, number> = {};
    for (const [event, count] of Object.entries(entry.counts)) {
      if (!Object.hasOwn(eventLabels, event) || typeof count !== 'number' || !Number.isSafeInteger(count) || count < 1) {
        throw new Error('Invalid Relay journal count');
      }
      counts[event] = count;
    }
    previous = entry.startMs;
    return {startMs: entry.startMs, partial: entry.partial, gapBefore: entry.gapBefore, counts};
  });
  return {currentObservation: value.currentObservation, windows};
}

export function RelayOperationsJournal({panel, blocked, language, t}: {
  panel: RefObject<HTMLDetailsElement | null>;
  blocked: boolean;
  language: 'ru' | 'en';
  t(key: string): string;
}) {
  const request = useRef(0);
  const pending = useRef(false);
  const [open, setOpen] = useState(false);
  const [state, setState] = useState<'idle' | 'loading' | 'ready' | 'failed'>('idle');
  const [report, setReport] = useState<JournalReport>();
  const load = useCallback(async () => {
    if (!panel.current?.open || pending.current) return;
    pending.current = true;
    const id = ++request.current;
    setState('loading');
    try {
      const result = decodeReport(await window.manager.perform('relay-operations'));
      if (request.current !== id || !panel.current?.open) return;
      setReport(result);
      setState('ready');
    } catch {
      if (request.current === id && panel.current?.open) setState('failed');
    } finally {
      pending.current = false;
      if (request.current !== id && panel.current) setState('idle');
    }
  }, [panel]);
  useEffect(() => {
    if (open && !blocked && state === 'idle') void load();
  }, [open, blocked, state, load]);
  useEffect(() => () => { request.current++; }, []);

  const date = new Intl.DateTimeFormat(language, {dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC'});
  const number = new Intl.NumberFormat(language);
  const status = state === 'loading' ? 'relayReading' : state === 'failed' ? 'relayJournalReadFailed' :
    state === 'ready' && report?.currentObservation === 'unavailable' ? 'relayJournalObservationUnavailable' : null;
  return <details id="relay-operation-journal" ref={panel} className="card relay-journal" onToggle={event => {
    const next = event.currentTarget.open;
    setOpen(next);
    if (!next) {
      request.current++;
      if (!pending.current) setState('idle');
    }
  }}>
    <summary>{t('relayJournal')}</summary>
    {open && <>
      {status && <p role="status">{t(status)}</p>}
      {state === 'ready' && report?.windows.length === 0 && <p>{t('relayJournalEmpty')}</p>}
      {!!report?.windows.length && state !== 'ready' && <p>{t('relayJournalPrevious')}</p>}
      {!!report?.windows.length && <ul className="relay-journal-windows" aria-label={t('relayJournal')}>
        {[...report.windows].reverse().map(({startMs, partial, gapBefore, counts}, index) => <li key={startMs + '.' + index}>
          <div>
            <time dateTime={new Date(startMs).toISOString()}>{date.format(startMs)} UTC</time>
            {partial && <> · {t('relayJournalPartial')}</>}
            {gapBefore && <> · {t('relayJournalGap')}</>}
          </div>
          <div>{Object.keys(counts).length ? Object.entries(counts).map(([event, count]) =>
            t(eventLabels[event as keyof typeof eventLabels]) + ' ' + number.format(count)).join(' · ') :
            t('relayJournalNoEvents')}</div>
        </li>)}
      </ul>}
      <div className="modal-actions">
        <button type="button" className="secondary" disabled={blocked || state === 'loading'} onClick={() => void load()}>
          {t('refresh')}
        </button>
      </div>
    </>}
  </details>;
}
