import { useEffect, useRef, useState } from 'react';
import { t } from './i18n';
import { Button } from './ui/Button';
import { pawLockFailure } from './pawLockFailure';

type Interval = 1 | 5 | 15 | 30 | null;
type Configuration = { state: 'on' | 'off'; idleMinutes: Interval;
  availability: 'available' | 'unavailable' | 'device-missing' | 'not-configured' | 'policy-denied' | 'busy' };
export type PawLockSettingsAccess = {
  get: () => Promise<Configuration>;
  change: (request: { enabled: boolean; idleMinutes: Interval }) => Promise<string>;
  lock: () => Promise<boolean>;
  openSignIn: () => Promise<boolean>;
};

const choices: { value: string; minutes: Interval; label: string }[] = [
  { value: '1', minutes: 1, label: '1 минута' },
  { value: '5', minutes: 5, label: '5 минут' },
  { value: '15', minutes: 15, label: '15 минут' },
  { value: '30', minutes: 30, label: '30 минут' },
  { value: 'never', minutes: null, label: 'Никогда' },
];

export function PawLockSettings({ get, change, lock, openSignIn }: PawLockSettingsAccess) {
  const [configuration, setConfiguration] = useState<Configuration>();
  const [interval, setInterval] = useState<Interval>(5);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string>();
  const [attempt, setAttempt] = useState(0);
  const active = useRef(true);
  useEffect(() => {
    let live = true;
    active.current = true;
    void get().then(value => {
      if (!live) return;
      setConfiguration(value);
      setInterval(value.idleMinutes);
    }, () => { if (live) setMessage('Не удалось прочитать настройку блокировки Paw.'); });
    return () => { live = false; active.current = false; };
  }, [get, attempt]);

  async function apply(enabled: boolean) {
    if (!configuration || busy) return;
    setBusy(true);
    setMessage(undefined);
    try {
      const result = await change({ enabled, idleMinutes: interval });
      if (!active.current) return;
      if (result === 'saved') {
        setConfiguration({ ...configuration, state: enabled ? 'on' : 'off', idleMinutes: interval });
      } else if (result === 'cancelled') setMessage('Проверка отменена. Настройка не изменена.');
      else if (result === 'focus-required') setMessage('Вернитесь в окно PawTalk и повторите действие.');
      else if (['device-missing', 'not-configured', 'policy-denied', 'busy', 'retries-exhausted'].includes(result))
        setMessage(pawLockFailure(result));
      else setMessage('Не удалось подтвердить изменение. Настройка не изменена.');
    } catch { if (active.current) setMessage('Не удалось изменить настройку блокировки Paw.'); }
    finally { if (active.current) setBusy(false); }
  }

  return <section className="paw-lock-settings form-fields" aria-label={t('Блокировка личного пространства')}>
    <h2>{t('Блокировка личного пространства')}</h2>
    <p>{t('Повторная проверка средствами Windows закрывает Paw, сохраняя работу Community.')}</p>
    {!configuration && !message && <p role="status">{t('Проверяем настройку блокировки Paw…')}</p>}
    {!configuration && message && <Button type="button" onClick={() => {
      setMessage(undefined);
      setAttempt(value => value + 1);
    }}>{t('Повторить')}</Button>}
    {configuration && <>
      <p role="status">{t(configuration.state === 'on' ? 'Блокировка Paw включена' : 'Блокировка Paw выключена')}</p>
      <label>{t('Блокировать после бездействия Windows')}
        <select value={interval === null ? 'never' : String(interval)} disabled={busy || configuration.availability !== 'available'}
          onChange={event => setInterval(choices.find(item => item.value === event.target.value)?.minutes ?? 5)}>
          {choices.map(choice => <option key={choice.value} value={choice.value}>{t(choice.label)}</option>)}
        </select>
      </label>
      {configuration.availability === 'available' ? <>
        {configuration.state === 'off' ?
          <Button type="button" disabled={busy} onClick={() => void apply(true)}>{t('Включить блокировку Paw')}</Button> : <>
            <Button type="button" disabled={busy || interval === configuration.idleMinutes}
              onClick={() => void apply(true)}>{t('Сохранить время блокировки')}</Button>
            <Button type="button" disabled={busy} onClick={() => void apply(false)}>{t('Выключить блокировку Paw')}</Button>
          </>}
      </> : <>
        <p>{configuration.availability === 'unavailable'
          ? t('Windows Hello недоступен. Настройте способ входа Windows или восстановите клиент.')
          : pawLockFailure(configuration.availability)}</p>
        <Button type="button" onClick={() => void openSignIn().catch(() => setMessage('Не удалось открыть параметры Windows.'))}>{t('Открыть параметры входа Windows')}</Button>
      </>}
      {configuration.state === 'on' &&
        <Button type="button" disabled={busy} onClick={() => void lock().catch(() => setMessage('Не удалось заблокировать Paw.'))}>{t('Заблокировать Paw сейчас')}</Button>}
    </>}
    {message && <p className="text-error" role="alert">{t(message)}</p>}
  </section>;
}
