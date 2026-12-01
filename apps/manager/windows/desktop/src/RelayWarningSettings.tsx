import {Fragment, useState} from 'react';

const warningLimits = {profilePercent: 100, loadPercent: 100, diskFreeMiB: Math.floor(Number.MAX_SAFE_INTEGER / 2 ** 20)};
const warningFields = Object.keys(warningLimits) as (keyof typeof warningLimits)[];
export type RelayWarningValues = typeof warningLimits;

export function relayWarningValues(value: unknown): RelayWarningValues | null {
  if (!value || typeof value !== 'object' || Object.keys(value).length !== warningFields.length) return null;
  const record = value as RelayWarningValues;
  return warningFields.every(key => Object.hasOwn(record, key) && Number.isSafeInteger(record[key]) &&
    record[key] >= 0 && record[key] <= warningLimits[key]) ? record : null;
}

function sameValues(a: RelayWarningValues, b: RelayWarningValues) {
  return warningFields.every(key => a[key] === b[key]);
}

function draftValues(values: RelayWarningValues) {
  return {profilePercent: String(values.profilePercent), loadPercent: String(values.loadPercent), diskFreeMiB: String(values.diskFreeMiB)};
}

const labels = {
  profilePercent: 'relayWarningProfilesPercent', loadPercent: 'relayWarningLoadPercent', diskFreeMiB: 'relayWarningDiskMiB',
};

export function RelayWarningSettings({values, blocked, onSaved, t}: {
  values: RelayWarningValues;
  blocked: boolean;
  onSaved(values: RelayWarningValues): void;
  t(key: string): string;
}) {
  const [draft, setDraft] = useState(() => draftValues(values));
  const [review, setReview] = useState<RelayWarningValues | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<'conflict' | 'failed' | null>(null);
  const candidate = warningFields.every(key => /^[0-9]+$/.test(draft[key])) ? relayWarningValues({
    profilePercent: Number(draft.profilePercent), loadPercent: Number(draft.loadPercent), diskFreeMiB: Number(draft.diskFreeMiB),
  }) : null;
  const unavailable = blocked || saving || error !== null;

  async function save() {
    if (!review || unavailable) return;
    setSaving(true);
    setError(null);
    try {
      const reply = await window.manager.perform('relay-warning-settings', {values: review, expected: values});
      const accepted = relayWarningValues(reply?.warningSettings);
      if (!accepted || !sameValues(accepted, review)) throw new Error('failed');
      setReview(null);
      onSaved(accepted);
    } catch (reason) {
      setReview(null);
      setError(reason instanceof Error && reason.message === 'conflict' ? 'conflict' : 'failed');
    } finally {
      setSaving(false);
    }
  }

  return (
    <form className="relay-warning-settings" aria-busy={saving} onSubmit={event => {
      event.preventDefault();
      if (!unavailable && !review && candidate && !sameValues(candidate, values)) {
        setReview(candidate);
        setError(null);
      }
    }}>
      {!review ? <div className="form-fields">
        {warningFields.map(key => <label key={key}>{t(labels[key])}
          <input type="number" min="0" max={warningLimits[key]} step="1" required value={draft[key]} disabled={unavailable}
            onChange={event => setDraft({...draft, [key]: event.target.value})} />
        </label>)}
      </div> : <>
        <p>{t('relayWarningReview')}</p>
        <dl className="relay-facts">{warningFields.map(key => <Fragment key={key}><dt>{t(labels[key])}</dt><dd>{review[key]}</dd></Fragment>)}</dl>
      </>}
      {error && <p role="alert">{t(error === 'conflict' ? 'conflict' : 'relayWarningSaveFailed')}</p>}
      <div className="modal-actions">
        {review ? <>
          <button type="button" className="secondary" disabled={saving} onClick={() => setReview(null)}>{t('cancel')}</button>
          <button type="button" disabled={unavailable} onClick={() => void save()}>{t(saving ? 'saving' : 'save')}</button>
        </> : <button type="submit" disabled={unavailable || !candidate || sameValues(candidate, values)}>{t('relayWarningReviewAction')}</button>}
      </div>
    </form>
  );
}
