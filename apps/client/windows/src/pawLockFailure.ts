import { t } from './i18n';

export function pawLockFailure(reason: string): string {
  switch (reason) {
    case 'cancelled': return t('Проверка отменена. Paw остаётся заблокированным.');
    case 'focus-required': return t('Вернитесь в окно PawTalk и повторите разблокирование.');
    case 'device-missing': return t('Устройство Windows Hello не обнаружено.');
    case 'not-configured': return t('Настройте Windows Hello для этой учётной записи.');
    case 'policy-denied': return t('Проверка Windows Hello запрещена политикой Windows.');
    case 'busy': return t('Windows Hello занят. Повторите попытку.');
    case 'retries-exhausted': return t('Лимит попыток Windows Hello исчерпан. Повторите позже.');
    default: return t('Windows Hello сейчас недоступен. Проверьте параметры входа Windows или восстановите клиент.');
  }
}
