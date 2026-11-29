import { Icon } from './Controls';
import { t, useLanguage } from './i18n';
import { Modal } from './Modal';
import { Button } from './ui/Button';

const stages = ['queued', 'relay-accepted', 'device-delivered', 'read'] as const;
type Stage = typeof stages[number] | 'expired';

const messages = {
  queued: ['clock', 'В очереди', 'Зашифрованное сообщение сохранено на этом устройстве и ждёт отправки.'],
  'relay-accepted': ['check', 'Принято узлом', 'Узел подтвердил приём. Теперь ждём квитанцию устройства получателя.'],
  'device-delivered': ['checks', 'Доставлено', 'Устройство получателя подтвердило доставку.'],
  read: ['checks', 'Прочитано', 'Для этого статуса нужна отдельная квитанция прочтения.'],
  expired: ['clock', 'Срок отправки истёк', 'Срок действия сообщения закончился. Автоматические повторы прекращены.'],
} satisfies Record<Stage, [string, string, string]>;

export function FriendsDeliveryButton({ status, onClick }: {
  status: FriendsOutgoingMessage['deliveryStatus'];
  onClick(button: HTMLButtonElement): void;
}) {
  const [icon, label] = messages[status];
  return <button type="button" className="icon-button friends-delivery-indicator" title={t(label)}
    aria-label={t(label)} aria-haspopup="dialog" onClick={event => onClick(event.currentTarget)}>
    <Icon name={icon} size={16}/>
  </button>;
}

export function FriendsDeliveryIcon({ status }: { status: FriendsOutgoingMessage['deliveryStatus'] }) {
  const [icon, label] = messages[status];
  return <span className="friends-directory-preview-status" role="img" title={t(label)} aria-label={t(label)}>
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
  const currentIndex = stages.findIndex(stage => stage === status);
  const steps: readonly Stage[] = status === 'expired' ? [...stages, 'expired'] : stages;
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
        return <li key={step} aria-current={current ? 'step' : undefined}
          className={current ? 'is-current' : (currentIndex < 0 || index > currentIndex) ? 'is-future' : undefined}>
          <Icon name={icon} size={16}/>
          <div><strong>{t(label)}</strong>{current && <span>{t('Сейчас')}</span>}
            <p>{t(description)}</p></div>
        </li>;
      })}
    </ol>
  </Modal>;
}
