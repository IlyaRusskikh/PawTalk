# F7: граница совместимости решений по запросу в друзья

Статус: **маршруты protocol 7 закрыты**. Этот документ фиксирует переходный
контракт и проверки, необходимые до их включения. Миграция ёмкости F6→F7 сама
по себе не авторизует выдачу доказательств решения или доставку pre-accept.

## Сохраняем ожидающие запросы F6

Подписанные до миграции genesis, transfer, confirmation и requester ACK
остаются исходными байтами. Нельзя добавлять `originProtocol` внутрь старого
подписанного объекта: это изменит подписанные байты. Новый типизированный
контейнер должен хранить `originProtocol=6` отдельно и связывать его с точным
digest исходной цепочки, её текущим head и подписанным Host checkpoint.
Самостоятельная метка от Relay или другого клиента полномочий не даёт.

После подтверждённого Host CLEAN7 новое звено использует только отдельный
v7 signature domain и явную версию. Его `predecessor` указывает на точный
digest последнего проверенного звена F6 либо v7. Проверяющий выбирает один
алгоритм по защищённому происхождению звена; он не пробует подпись сначала
как F6, затем как F7. Старый F6-объект допускается только как историческое
звено уже зафиксированного эпизода и не может стать новой операцией в F7.

## Независимое доказательство Host

Перед открытием маршрутов Manager должен определить единственный v7 issuer:

- отдельные request/response/attestation domains с суффиксом `-v3`, proof
  schema 3 и operation `friend-decision-observe-v7`; Host floor при этом
  остаётся schema 2 с `minimumProtocol=7`;
- точный `relayId`, `generationId`, Server/Community identity, текущий
  committed F7 head, decision head, requester/request digest, адресное
  устройство, nonce клиента и срок;
- подписанную lineage `{predecessorHead,transitionHead,approvalDigest}`:
  F6 head до миграции, F7 head остановленного перехода и digest отдельного
  подписанного Host approval. Перед подписью Host проверяет весь аутентичный
  путь `predecessorHead → transitionHead → current CLEAN7 head`;
- выдачу только при durable CLEAN7, завершённом broker transition, отсутствии
  PREPARED/quarantine и проверенной schema 5 projection;
- независимую проверку Server и Client без принятия v5/v6 proof как v7.

Порядок v3 MAC/signature frame: обычные поля F6 до текущего Host head
включительно, затем семь полей lineage (revision/operation/digest обоих
heads, approvalDigest), затем прежние поля запроса или decision proof.
Отсутствующее lineage или старые domains не принимаются. Parser этого кадра
можно проверить отдельно, но это не разрешает вызов issuer.

Пока не квалифицированы долговременный Host checkpoint физического broker,
его read-only проверка до запуска и authenticated live status от уже pinned
Server, v7 issuer не может подписывать proof. Broker receipt от stopped
перехода нельзя выдавать за проверку текущего payload. Новый checkpoint
фиксирует digest точной конфигурации v1/v2, а не изменяющейся очереди.

## Отрицательная приёмка перед открытием

1. F6 genesis и текущий signed head переживают stopped F7 migration без
   изменения байтов; новый v7 transfer наследует именно этот predecessor.
2. Client отвергает F6 подпись, предъявленную как новое звено v7, и v7
   подпись, предъявленную как историческое звено F6. Произвольный
   `originProtocol=6` без Host-bound digest отвергается.
3. Старый v5/v6 Host proof, другой F7 head, generation, decision head,
   requester, устройство, nonce или истёкший срок не открывают маршрут.
4. PREPARED, потеря Host key/nonce, rollback schema/authority, отзыв grant,
   смена roster, закрытие или блокировка эпизода останавливают выдачу,
   повторную отправку и применение.
5. Неоднозначный HTTPS ответ повторяется тем же bearer, envelope ID и
   ciphertext; Signal-сессия не шифрует эти страницы повторно.
6. Старый Server/Manager не открывает Relay на schema 5; Community продолжает
   работать по собственным правилам.
7. Отдельно проверяются Linux Manager, Windows SCM, два установленных
   Windows Client, восстановление из старой копии и точный SHA общего CI.

Существующий `TestFriendDecisionF7RequiresQualifiedHostAndClientContract`
охраняет закрытое состояние до появления полного контракта. После реализации
его заменяют позитивный и перечисленные отрицательные тесты, но не удаляют
отказ для старых proof и подписей.
