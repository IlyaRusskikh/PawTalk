import { Icon } from './Controls';
import { t, useLanguage } from './i18n';
import { Modal } from './Modal';
import { Button } from './ui/Button';

const relayAvailability = {
  'not-configured': 'Не настроен',
  unverified: 'Не проверен',
  reachable: 'Доступен',
  unavailable: 'Недоступен',
} satisfies Record<FriendsRelayDiagnostics['availability'], string>;

const relayIssues = {
  'consent-missing': 'Для доставки нужно согласие устройств.',
  'route-inactive': 'Маршрут доставки сейчас не активен.',
  'relay-denied': 'Relay отклонил запрос проверки.',
  'relay-unavailable': 'Не удалось связаться с Relay.',
} satisfies Record<NonNullable<FriendsRelayDiagnostics['issue']>, string>;

export function FriendsRelayDiagnosticsDialog({ result, onRefresh, onClose }: {
  result?: FriendsRelayDiagnosticsResult;
  onRefresh(): void;
  onClose(): void;
}) {
  const language = useLanguage();
  const numbers = new Intl.NumberFormat(language);
  return <Modal title={t('Диагностика доставки')} onClose={onClose}
    footer={<div className="modal-actions">
      <Button type="button" onClick={onClose} autoFocus>{t('Закрыть')}</Button>
      <Button type="button" variant="primary" disabled={!result} onClick={onRefresh}>{t('Обновить')}</Button>
    </div>}>
    <div aria-busy={!result || undefined}>
      {!result && <p role="status">{t('Проверяем маршрут доставки…')}</p>}
      {result && result.status !== 'ready' && <p role="status">{t('Не удалось проверить доставку.')}</p>}
      {result?.status === 'ready' && <>
        <dl className="friends-relay-diagnostics">
          <div><dt>{t('Текущий маршрут')}</dt><dd>{result.currentRoute ? <bdi>{result.currentRoute}</bdi> : t('Не настроен')}</dd></div>
          <div><dt>{t('Резервный маршрут')}</dt><dd>{result.backupRoute ? <bdi>{result.backupRoute}</bdi> : t('Не настроен')}</dd></div>
          <div><dt>{t('Доступность Relay')}</dt><dd>{t(relayAvailability[result.availability] ?? 'Не проверен')}</dd></div>
          <div><dt>{t('Время ответа Relay')}</dt><dd>{result.roundTripMs === null
            ? t('Не измерено') : t('{0} мс', numbers.format(result.roundTripMs))}</dd></div>
          <div><dt>{t('Тексты в ожидании')}</dt><dd>{numbers.format(result.pendingTexts)}</dd></div>
          <div><dt>{t('Подготовленные пакеты для устройств')}</dt><dd>{numbers.format(result.preparedPackets)}</dd></div>
        </dl>
        {result.issue && relayIssues[result.issue] && <p role="status">{t(relayIssues[result.issue])}</p>}
      </>}
    </div>
  </Modal>;
}

const stages = ['queued', 'relay-accepted', 'device-delivered', 'read'] as const;
type Stage = FriendsOutgoingMessage['deliveryStatus'];

const messages = {
  queued: ['clock', 'В очереди', 'Сообщение сохранено на этом устройстве и ждёт отправки.'],
  'authorization-required': ['clock', 'Нужно подтвердить устройство', 'Узел сообщил, что одноразовый ключ истёк. Сообщение сохранено в очереди. Для нового маршрута потребуются подтверждения обоих устройств.'],
  'relay-accepted': ['check', 'Принято узлом', 'Узел подтвердил приём. Теперь ждём квитанцию устройства получателя.'],
  'device-delivered': ['checks', 'Доставлено', 'Устройство получателя подтвердило доставку.'],
  read: ['checks', 'Прочитано', 'Для этого статуса нужна отдельная квитанция прочтения.'],
  expired: ['clock', 'Срок отправки истёк', 'Срок действия сообщения закончился. Автоматические повторы прекращены.'],
  'delivery-uncertain': ['clock', 'Доставка не подтверждена', 'Срок отправки истёк. Чтобы избежать дублирования, дождитесь квитанции устройства.'],
} satisfies Record<Stage, [string, string, string]>;

export function FriendsDeliveryButton({ status, onClick }: {
  status: FriendsOutgoingMessage['deliveryStatus'];
  onClick(button: HTMLButtonElement): void;
}) {
  const [icon, label] = messages[status];
  return <button type="button" className="icon-button friends-delivery-indicator" title={t(label)}
    data-delivery-status={status} aria-label={t(label)} aria-haspopup="dialog" onClick={event => onClick(event.currentTarget)}>
    <Icon name={icon} size={16}/>
  </button>;
}

export function FriendsDeliveryIcon({ status }: { status: FriendsOutgoingMessage['deliveryStatus'] }) {
  const [icon, label] = messages[status];
  return <span className="friends-directory-preview-status" data-delivery-status={status} role="img" title={t(label)} aria-label={t(label)}>
    <Icon name={icon} size={14}/>
  </span>;
}

export function FriendsDeliveryDialog({ message, peer, onClose }: {
  message: FriendsOutgoingMessage;
  peer: string;
  onClose(): void;
}) {
  const language = useLanguage();
  const status = message.deliveryStatus;
  const currentIndex = status === 'authorization-required' ? 1 : stages.findIndex(stage => stage === status);
  const steps: readonly Stage[] = status === 'authorization-required' ? ['queued', status]
    : currentIndex === -1 ? [...stages, status] : stages;
  const sentAt = new Date(message.sentAtMs);
  return <Modal title={t('Статус сообщения')} onClose={onClose}
    footer={<Button type="button" onClick={onClose}>{t('Закрыть')}</Button>}>
    <p className="friends-delivery-meta"><bdi>{peer}</bdi>{!Number.isNaN(sentAt.getTime()) && <>
      {' · '}<time dateTime={sentAt.toISOString()}>{sentAt.toLocaleString(language)}</time>
    </>}</p>
    <ol className="friends-delivery-steps">
      {steps.map((step, index) => {
        const [icon, label, description] = messages[step];
        const current = step === status;
        return <li key={step} data-delivery-status={step} aria-current={current ? 'step' : undefined}
          className={current ? 'is-current' : (currentIndex < 0 || index > currentIndex) ? 'is-future' : undefined}>
          <Icon name={icon} size={16}/>
          <div><strong>{t(label)}</strong>{current && <span>{t('Сейчас')}</span>}
            <p>{t(current && step === 'read' ? 'Получена квитанция прочтения.' : description)}</p>
            {step === 'relay-accepted' && message.relayStorage && <p>{t(message.relayStorage === 'volatile'
              ? 'Узел сообщил о временном хранении в памяти.' : 'Узел сообщил о постоянном хранении.')}</p>}
          </div>
        </li>;
      })}
    </ol>
  </Modal>;
}
