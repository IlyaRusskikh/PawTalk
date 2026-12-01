import { useLayoutEffect, useRef, useState } from 'react';
import { t, useLanguage } from './i18n';
import { Modal } from './Modal';
import { Button } from './ui/Button';

type Ready = Extract<FriendsRelayAdmissionInvitationPreview, { status: 'ready' }>;
type Outcome = FriendsRelayAdmissionInvitationOutcome;
type Desktop = NonNullable<Window['desktop']>;
export type FriendsRelayInvitationAccess = {
  preview: NonNullable<Desktop['friendsRelayInvitationPreview']>;
  apply: NonNullable<Desktop['friendsRelayInvitationApply']>;
};

const outcomes: Record<Outcome, string> = {
  admitted: 'Допуск к Relay получен.',
  'already-admitted': 'Допуск к Relay уже есть.',
  'roster-pending': 'Допуск к Relay получен. Актуальность реестра устройств пока не подтверждена.',
  cancelled: 'Подключение к Relay отменено.',
  unavailable: 'Не удалось подтвердить подключение к Relay. Проверьте приглашение и состояние узла.',
};

export function FriendsRelayInvitationDialog({ access, onClear, onClose }: {
  access: FriendsRelayInvitationAccess;
  onClear(callback: () => void): () => void;
  onClose(): void;
}) {
  const language = useLanguage();
  const input = useRef<HTMLTextAreaElement>(null);
  const generation = useRef(0);
  const pending = useRef(false);
  const [busy, setBusy] = useState(false);
  const [checked, setChecked] = useState<Ready>();
  const [outcome, setOutcome] = useState<Outcome>();
  const [invalid, setInvalid] = useState(false);

  function clearInput() {
    if (input.current) input.current.value = '';
  }
  useLayoutEffect(() => {
    function clear() {
      generation.current++;
      pending.current = false;
      clearInput();
      setChecked(undefined);
      setOutcome(undefined);
      setInvalid(false);
      setBusy(false);
    }
    function visible() { if (document.hidden) clear(); }
    const off = onClear(clear);
    const field = input.current;
    window.addEventListener('blur', clear);
    document.addEventListener('visibilitychange', visible);
    return () => {
      generation.current++;
      if (field) field.value = '';
      off();
      window.removeEventListener('blur', clear);
      document.removeEventListener('visibilitychange', visible);
    };
  }, [onClear]);

  async function run<T>(operation: () => Promise<T>, received: (value: T) => void, failed: () => void) {
    if (pending.current || document.hidden || !document.hasFocus()) return;
    pending.current = true;
    const revision = ++generation.current;
    const current = () => generation.current === revision && !document.hidden && document.hasFocus();
    setBusy(true);
    setChecked(undefined);
    setInvalid(false);
    setOutcome(undefined);
    try {
      const value = await operation();
      if (current()) received(value);
    } catch { if (current()) failed(); }
    finally {
      if (generation.current === revision) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  function review() {
    const field = input.current;
    if (!field?.value.trim()) return;
    void run(() => {
      try { return access.preview(field.value.trim()); }
      finally { clearInput(); }
    }, value => {
      if (value.status === 'ready' && value.expiresAtMs > Date.now() && value.expiresAtMs <= 8_640_000_000_000_000) setChecked(value);
      else setInvalid(true);
    }, () => setInvalid(true));
  }

  function apply() {
    if (!checked || checked.expiresAtMs <= Date.now()) {
      setChecked(undefined);
      setInvalid(true);
      return;
    }
    const { token } = checked;
    void run(() => access.apply(token), value => setOutcome(Object.hasOwn(outcomes, value.status) ? value.status : 'unavailable'),
      () => setOutcome('unavailable'));
  }

  return <Modal title={t('Подключение по приглашению Relay')} onClose={onClose}
    error={invalid ? t('Не удалось проверить приглашение Relay. Вставьте действующее приглашение для этого профиля.') : undefined}>
    {!checked && !outcome && <form className="form-fields" onSubmit={event => { event.preventDefault(); review(); }}>
      <label>{t('Код приглашения Relay')}
        <textarea autoFocus ref={input} rows={3} autoComplete="off" spellCheck={false} disabled={busy}/>
      </label>
      <div className="modal-actions">
        <Button type="button" onClick={onClose}>{t('Отмена')}</Button>
        <Button type="submit" disabled={busy}>{t('Проверить приглашение')}</Button>
      </div>
    </form>}
    {checked && <div className="form-fields">
      <p>{t('Сверьте адрес и отпечаток TLS у отправителя приглашения перед подключением.')}</p>
      <dl>
        <dt>{t('Адрес Relay')}</dt><dd><bdi>{checked.route.origin}</bdi></dd>
        <dt>{t('ID Relay')}</dt><dd><bdi>{checked.route.relayId}</bdi></dd>
        <dt>{t('Поколение Relay')}</dt><dd><bdi>{checked.route.generationId}</bdi></dd>
        <dt>{t('Отпечаток TLS')}</dt><dd><bdi>{checked.route.tlsFingerprint}</bdi></dd>
      </dl>
      <p>{t('Приглашение действует до {0}', new Date(checked.expiresAtMs).toLocaleString(language))}</p>
      <div className="modal-actions">
        <Button type="button" onClick={onClose}>{t('Отмена')}</Button>
        <Button type="button" variant="primary" disabled={busy} onClick={apply}>{t('Подключить Relay')}</Button>
      </div>
    </div>}
    {busy && <p role="status">{t('Проверяем…')}</p>}
    {outcome && <div className="form-fields">
      <p role={outcome === 'unavailable' ? 'alert' : 'status'}>{t(outcomes[outcome])}</p>
      <div className="modal-actions"><Button type="button" onClick={onClose}>{t('Закрыть')}</Button></div>
    </div>}
  </Modal>;
}
