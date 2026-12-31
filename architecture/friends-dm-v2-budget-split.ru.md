# V2 mailbox: граница миграции ёмкости

Статус: подготовлен низкоуровневый SQLite split; штатное включение v2 закрыто. Решение владельца о дополнительном Host storage для существующих поколений либо reset поколения ожидается. Числа ёмкости из тестов не являются рабочей политикой.

## Контракт

- Существующие v1 budget, broker slots, IDs и JetStream stream остаются на месте. V1 tombstones нельзя удалять ради освобождения места.
- V2 использует отдельный физический JetStream stream, отдельный SQLite budget и отдельные SQLite slots. Суммарная физическая ёмкость, лимиты записей и общие лимиты очереди задаются только точным решением Host.
- Низкоуровневая `MigrateDeviceMailboxBrokerBudgetSplit` работает внутри одной транзакции SQLite. Она проверяет прежний v1 budget, новый v1 budget, v2 budget, точную сумму mailbox bytes, digest решения и занятость v1. Уменьшение v1 ниже уже занятых slots отклоняется. До этой транзакции Host должен проверить подлинность решения, поколение и текущий authority head.
- `DeviceMailboxBudgetSplitDigest` связывает exact physical split и общие logical limits. SHA-256 считается по UTF-8 полям, разделённым нулевым байтом без завершающего разделителя: домен `pawtalk-relay-v2-budget-policy-v1`, relay ID, generation ID; затем previousV1, nextV1 и v2 (каждый stream ID, max records, max bytes, payload overhead, marker bytes); затем mailbox bytes, queue max reservations, queue max retained reservations, queue max reserved bytes, first-contact bytes, total store bytes. Все числа — канонические десятичные строки. Сам digest не является подписью: Host подписывает его вместе с текущим head и operation ID во внешнем плане.
- Миграция отклоняет старые строки с зарезервированным v2-префиксом. Так существующий v1 ID нельзя внезапно перенести в другую очередь. Ошибка до commit оставляет прежний budget и slots.
- После миграции новый Server должен проверять обе SQLite политики и оба JetStream stream при каждом запуске и checkpoint. Подготовленный следующий floor — Relay schema 5 / authority protocol 7 после F6 schema 4 / protocol 6. Старый Server должен быть исключён этим floor до снятия паузы Relay.
- Обычная очередь имеет также общие `MaxReservations`, `MaxRetainedReservations` и `MaxReservedBytes`. Host policy должна квалифицировать их вместе с физическим split. При старом заполненном v1 ledger и прежнем общем лимите свободный v2 stream сам по себе не даёт нового допуска.
- При полном v1 и решении **без дополнительного storage** уменьшение v1 невозможно: требуется новое поколение. При решении **с дополнительным storage** прежний v1 budget сохраняется, а Host явно выделяет отдельную ёмкость v2 и повышает общий logical limit в тех же пределах.

## Linux helper и Windows Manager

Обе платформы должны выдать одинаковое аутентифицированное решение с relay ID, generation ID, прежним и новым v1 budget, v2 budget, общими лимитами очереди, общей физической ёмкостью с учётом first-contact stream, текущим authority head, operation ID и digest. Применение: закрыть Relay и остановить новые записи; проверить доступное локальное хранилище и конфигурацию обоих streams; выполнить Host PREPARE; записать SQLite split и новый authority head одной транзакцией; выполнить Host FINALIZE; повторно сверить оба streams, SQLite budgets и checkpoint; только затем разрешить v2. Любая неоднозначность оставляет Relay в карантине. Community работает по своим правилам.

Windows Manager должен провести переход через привилегированный broker и Host Anchor. Linux helper — через локальный IPC с проверкой peer credentials и той же Host authority. Server не должен принимать неподписанный числовой план из собственного конфига как замену Host-решению.

Manager restore обязан восстановить согласованные SQLite, оба JetStream streams и attachments. Старый одно-stream checkpoint не разрешает открывать v2. Rollback Manager/Server ниже новой совместимой версии блокируется Host floor. Проверки установленного Windows клиента, Linux Compose, process kill и power loss остаются отдельными gates.
