import { useEffect, useState } from 'react';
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

type NewTextReadiness = NonNullable<FriendsRelayDiagnostics['newTextReadiness']>;
const primaryReadiness = { verified: 'Подтверждён для проверенного устройства', unverified: 'Не подтверждён' } satisfies
  Record<NewTextReadiness['primary'], string>;
const standbyReadiness = { 'locally-authorized': 'Разрешён локально, доступность не проверена', unconfirmed: 'Не подтверждён' } satisfies
  Record<NewTextReadiness['standby'], string>;
const pairMatchReadiness = { 'same-device': 'Одно и то же устройство', 'different-device': 'Разные устройства',
  unconfirmed: 'Не подтверждено' } satisfies Record<NewTextReadiness['pairMatch'], string>;
const existingReadiness = { ambiguous: 'Есть отправка с неясным результатом', prepared: 'Сохранены на прежнем маршруте', clear: 'Нет' } satisfies
  Record<NewTextReadiness['existing'], string>;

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
          <div><dt>{t('Резервный маршрут')}</dt><dd>{result.backupRoute ? <bdi>{result.backupRoute}</bdi> : t('Не подтверждён')}</dd></div>
          <div><dt>{t('Доступность Relay')}</dt><dd>{t(relayAvailability[result.availability] ?? 'Не проверен')}</dd></div>
          <div><dt>{t('Время ответа Relay')}</dt><dd>{result.roundTripMs === null
            ? t('Не измерено') : t('{0} мс', numbers.format(result.roundTripMs))}</dd></div>
          <div><dt>{t('Тексты в ожидании')}</dt><dd>{numbers.format(result.pendingTexts)}</dd></div>
          <div><dt>{t('Подготовленные пакеты для устройств')}</dt><dd>{numbers.format(result.preparedPackets)}</dd></div>
          {result.newTextReadiness && <>
            <div><dt>{t('Проверка текущего Relay')}</dt><dd>{t(primaryReadiness[result.newTextReadiness.primary])}</dd></div>
            <div><dt>{t('Новый текст через резервный Relay')}</dt><dd>{t(standbyReadiness[result.newTextReadiness.standby])}</dd></div>
            {result.newTextReadiness.standby === 'locally-authorized' &&
              <div><dt>{t('Устройства двух маршрутов')}</dt><dd>{t(pairMatchReadiness[result.newTextReadiness.pairMatch])}</dd></div>}
            <div><dt>{t('Ранее подготовленные отправки')}</dt><dd>{t(existingReadiness[result.newTextReadiness.existing])}</dd></div>
          </>}
        </dl>
        {result.backupRoute && <p>{t('Резерв разрешён для новых текстовых сообщений. Измерения относятся к текущему маршруту.')}</p>}
        {result.issue && relayIssues[result.issue] && <p role="status">{t(relayIssues[result.issue])}</p>}
      </>}
    </div>
  </Modal>;
}

const stages = ['queued', 'relay-accepted', 'device-delivered', 'read'] as const;
type Stage = FriendsOutgoingMessage['deliveryStatus'] | 'sending';

function displayStage(status: FriendsOutgoingMessage['deliveryStatus'], sending?: true): Stage {
  return status === 'queued' && sending ? 'sending' : status;
}

const messages = {
  queued: ['clock', 'В очереди', 'Сообщение сохранено на этом устройстве и ждёт отправки.'],
  sending: ['clock', 'Отправляется', 'Paw передаёт сообщение узлу доставки.'],
  'authorization-required': ['clock', 'Нужно подтвердить устройство', 'Узел сообщил, что одноразовый ключ истёк. Сообщение сохранено в очереди. Для нового маршрута потребуются подтверждения обоих устройств.'],
  'relay-accepted': ['check', 'Принято узлом', 'Узел подтвердил приём. Теперь ждём квитанцию устройства получателя.'],
  'device-delivered': ['checks', 'Доставлено', 'Устройство получателя подтвердило доставку.'],
  read: ['checks', 'Прочитано', 'Для этого статуса нужна отдельная квитанция прочтения.'],
  expired: ['clock', 'Срок отправки истёк', 'Срок действия сообщения закончился. Автоматические повторы прекращены.'],
  'delivery-uncertain': ['clock', 'Доставка не подтверждена', 'Автоматическая отправка остановлена. Если придёт квитанция устройства, статус обновится.'],
} satisfies Record<Stage, [string, string, string]>;

const waitingForDevicesMessage = ['clock', 'Ожидает подготовки к отправке',
  'Сообщение сохранено на этом устройстве. Paw продолжит отправку, когда будут доступны нужные ключи и разрешения.'];

function deliveryMessage(status: Stage, waitingForDevices?: true) {
  return status === 'queued' && waitingForDevices ? waitingForDevicesMessage : messages[status];
}

const nextAction = {
  queued: 'Paw продолжит отправку автоматически, когда будут доступны ключи и маршрут.',
  sending: 'Дождитесь ответа узла доставки.',
  'authorization-required': 'Подтвердите новый маршрут на обоих устройствах.',
  'relay-accepted': 'Дождитесь квитанции устройства получателя.',
  'device-delivered': 'Сообщение доставлено. Подтверждение прочтения придёт отдельно, если оно включено.',
  read: 'Сообщение прочитано. Дополнительных действий не требуется.',
  expired: 'Автоматические повторы остановлены. Проверьте доступные действия для этого сообщения.',
  'delivery-uncertain': 'Paw не отправит этот текст повторно: прежний пакет мог дойти.',
} satisfies Record<Stage, string>;

export function FriendsDeliveryButton({ status, sending, waitingForDevices, onClick }: {
  status: FriendsOutgoingMessage['deliveryStatus'];
  sending?: true;
  waitingForDevices?: true;
  onClick(button: HTMLButtonElement): void;
}) {
  const stage = displayStage(status, sending);
  const [icon, label] = deliveryMessage(stage, waitingForDevices);
  return <button type="button" className="icon-button friends-delivery-indicator" title={t(label)}
    data-delivery-status={stage} aria-label={t(label)} aria-haspopup="dialog" onClick={event => onClick(event.currentTarget)}>
    <Icon name={icon} size={16}/>
  </button>;
}

export function FriendsDeliveryIcon({ status, waitingForDevices }: { status: FriendsOutgoingMessage['deliveryStatus']; waitingForDevices?: true }) {
  const [icon, label] = deliveryMessage(status, waitingForDevices);
  return <span className="friends-directory-preview-status" data-delivery-status={status} role="img" title={t(label)} aria-label={t(label)}>
    <Icon name={icon} size={14}/>
  </span>;
}

export function FriendsDeliveryDialog({ message, peer, openRelayNodes, onRestoreDraft, onClose }: {
  message: FriendsOutgoingMessage;
  peer: string;
  openRelayNodes?(): void;
  onRestoreDraft?(): void;
  onClose(): void;
}) {
  const [confirmRestore, setConfirmRestore] = useState(false);
  useEffect(() => { if (!onRestoreDraft) setConfirmRestore(false); }, [onRestoreDraft]);
  const language = useLanguage();
  const status = displayStage(message.deliveryStatus, message.sending);
  const exceptional = status === 'sending' || status === 'authorization-required' || status === 'expired' || status === 'delivery-uncertain';
  const currentStep = exceptional ? null : status;
  const currentIndex = currentStep === null ? -1 : stages.findIndex(step => step === currentStep);
  const knownIndex = exceptional ? message.relayWasAccepted ? 1 : 0 : currentIndex;
  const sentAt = new Date(message.sentAtMs);
  return <Modal title={t('Статус сообщения')} onClose={onClose}
    footer={<div className="modal-actions">
      <Button type="button" onClick={onClose}>{t('Закрыть')}</Button>
      {onRestoreDraft && <Button type="button" onClick={() => {
        if (confirmRestore) onRestoreDraft();
        else setConfirmRestore(true);
      }}>{t(confirmRestore ? 'Подтвердить возврат' : 'Вернуть в черновик')}</Button>}
      {openRelayNodes && <Button type="button" variant="primary" onClick={openRelayNodes}>{t('Открыть узлы')}</Button>}
    </div>}>
    <p className="friends-delivery-meta"><bdi>{peer}</bdi>{!Number.isNaN(sentAt.getTime()) && <>
      {' · '}<time dateTime={sentAt.toISOString()}>{sentAt.toLocaleString(language)}</time>
    </>}</p>
    <ol className="friends-delivery-steps">
      {stages.map((step, index) => {
        const current = step === currentStep;
        const [icon, label, description] = deliveryMessage(step, current ? message.waitingForDevices : undefined);
        return <li key={step} data-delivery-status={step} aria-current={current ? 'step' : undefined}
          className={current ? 'is-current' : index > knownIndex ? 'is-future' : undefined}>
          <Icon name={icon} size={16}/>
          <div><strong>{t(label)}</strong>{current && <span>{t('Сейчас')}</span>}
            <p>{t(current && step === 'read' ? 'Получена квитанция прочтения.' : description)}</p>
            {step === 'relay-accepted' && message.relayStorage && <p>{t(message.relayStorage === 'volatile'
              ? 'Узел сообщил о временном хранении в памяти.' : 'Узел сообщил о постоянном хранении.')}</p>}
          </div>
        </li>;
      })}
    </ol>
    {exceptional && <div className="friends-delivery-exception is-current" data-delivery-status={status} aria-current="step" role="status">
      <strong>{t(deliveryMessage(status)[1])}</strong><span>{t('Сейчас')}</span>
      <p>{t(deliveryMessage(status)[2])}</p>
    </div>}
    <p className="friends-delivery-next"><strong>{t('Что дальше')}</strong>{' '}{t(nextAction[status])}</p>
    {confirmRestore && onRestoreDraft && <p role="status">{t('Если сообщение ещё не подготовлено для устройств, оно будет удалено из очереди, а текст сохранён в черновике. Если отправка уже началась, действие не выполнится.')}</p>}
    {openRelayNodes && <p>{t('Для этого контакта не выбран узел доставки.')}</p>}
  </Modal>;
}
