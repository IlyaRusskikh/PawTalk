# F7: непрозрачное доказательство события до принятия дружбы

Статус: выключенный квалификационный контракт. Этот формат не открывает удалённую отмену и не является разрешением обычных ЛС.

`evidence_json` — канонический UTF-8 JSON без пробелов, максимум 32 768 байт. Порядок полей верхнего уровня: `version`, `requesterCommitment`, `decisionChain`, `holders`. `version=1`. Никакого `kind`, текста события или исходного E2EE proof в Host wire нет.

`requesterCommitment` имеет точный порядок полей: `version`, `scopeDigest`, `eventDigest`, `audienceDigest`, `decisionHeadDigest`, `requesterDeviceId`, `issuedAtMs`, `expiresAtMs`, `signature`. Первые восемь полей подписаны Ed25519 ключом устройства отправителя из **ранее проверенного исходного запроса**, а не ключом, заявленным в evidence. Фрейм `signatureFrame` с length-prefixed UTF-8 полями:

```
"pawtalk-friends-preaccept-event-fence-requester-v1",
"1", scopeDigest, eventDigest, audienceDigest, decisionHeadDigest,
requesterDeviceId, decimal(issuedAtMs), decimal(expiresAtMs)
```

`scopeDigest` — текущий `opaqueFenceScopeDigest`: точные Relay, поколение, профили, устройства, исходный request ID/digest, decision epoch/head, event и audience digests. Исходный подписанный E2EE event определяет `eventDigest` у клиентов; Host проверяет подпись обязательства и квитанции, но **не заявляет**, что знает семантику скрытого события. Отправитель не может выбрать иной ключ без расхождения с protected original request. Сроки положительные safe integers, `issuedAtMs < expiresAtMs`.

`decisionChain` — существующая исходная подписанная запись `{version,scope,genesis,transfers,pending,closure}` без пересказа в новом формате. Go проверяет подписи genesis, каждой передачи, requester ACK и exact predecessor, а также текущий Host decision head, прежде чем принять evidence. Исторический F6 origin остаётся явно типизированным; после CLEAN7 новые звенья требуют отдельный v7 frame. Старый F6 frame не принимается как v7.

Текущая цепочка F6/F7 допускает максимум 16 передач и epoch 1…17. Это отдельный предел от максимум 17 устройств в audience. Epoch 18 закрывается отказом; изменение лимита потребует согласованной миграции схемы и протокола.

`holders` — отсортированный по возрастанию `deviceId` массив от 1 до 17 элементов `{deviceId,deviceKey,receipt}`. `receipt` либо `null`, либо существующий подписанный opaque receipt v1. Device ID равен SHA-256 декодированного Ed25519 public key. Go сверяет **полный исторический набор** точных устройств и ключей с защищённым roster/grant; один JSON и его хеш источником состава не становятся. `audienceDigest` покрывает ровно этот набор. Все ненулевые квитанции подписаны соответствующими holder keys и привязаны к `scopeDigest`; event/receipt IDs уникальны. Receipt lifetime лежит внутри срока commitment.

`receiptsRoot = SHA256("pawtalk-friends-preaccept-event-fence-partial-receipts-v1\0" || JSON.stringify(всех ненулевых receipts в порядке holders))`. Пустой массив допустим в `PENDING`. Host хранит `receiptCount` и делает CAS по старым `receiptsRoot`, phase и decision head: допускается только добавление ранее отсутствовавших проверенных квитанций. `COMPLETE` требует квитанции от **каждого** исторического holder; `CLOSED` — отдельный монотонный Host tombstone и не означает завершённой доставки. Повтор тех же байт идемпотентен; замена старой квитанции и возврат `COMPLETE/CLOSED` в `PENDING` запрещены. Handoff переносит незавершённое evidence вместе с неизменными event/audience/исходным decision-head digests и проверенным predecessor; если это невозможно, Host закрывает fence. Новый holder не подменяет прежний исторический набор.

После expiry `PENDING/COMPLETE` не принимают новые операции. `CLOSED` остаётся проверяемым исторически: подписи, исходная цепочка и точные holders проверяются, но `now < expiresAtMs` не требуется. Из `CLOSED` допустим только точный повтор той же записи; выдача, добавление квитанции и возврат к активной фазе запрещены. Это правило должен обеспечивать и защищённый Host CAS; Client codec служит дополнительной проверкой.

Вектор Node↔Go: seed requester `0x11`×32, public key `0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc`; `scopeDigest=2df83cec9a3d84655a42e16e0a680e8f1d032084916c54638c7e0bb049b34323`; SHA-256 фрейма `01ca1f10d374c2a391c411e1a58745b54042673f9d82059938205dc16b0ac86a`; signature `ROu5DaWq4S24VUDw8KItSoYQ6PoNyXn5KXD7YiIjXKL8nkXRPJm8UrnicDhXQGoYcBLLDbULefmEhDIv-v2PCA`; пустой `receiptsRoot=829ec6561a66699a9de963798973e143f8431afb42df5c98f631bf941f4c5a3b`. Полный вектор и отрицательная замена audience проверяются тестами Client и Go.

Открытые gates: production Go parser, read-only Host worker, independent Host issuer, guarded CAS, согласование всех исторических устройств, реальный Signal/HTTPS transcript обоих событий, installed Client. До их прохождения route остаётся OFF.
