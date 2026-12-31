# F7 W05: нативная проверка физического состояния перед запуском

Статус: тестовый контракт. Штатный F7 startup, issuer и reset остаются выключенными. Проверка не должна запускаться на действующей установке.

Тест `TestWindowsRelayV2StoppedSnapshotSCMNative` запускается только при `PAWTALK_TEST_F7_W05_FIXTURE_JSON`. Без переменной он явно `SKIP`; при заданной переменной отсутствие прав LocalSystem или неверная среда — ошибка теста. Требуется отдельный прямой дочерний каталог ProgramData `PawTalk-F7-QA-` + 16 строчных hex-символов, отдельная demand-start SCM-служба Server, установленный Manager/Server и зафиксированный Server build с W05 `relay-v2-budget-broker-verify` не старше `2ab7f5a6`.

Внешний от Git JSON fixture (не добавлять в Git и журналы) содержит ровно:

```json
{
  "root": "<абсолютный QA-каталог ProgramData>",
  "capacityKey": "<64 hex, одноразовый тестовый Host MAC key>",
  "serverImageSha256": "<64 hex точных установленных Server bytes>",
  "checkpointLimits": {"attachmentLimit": 1, "totalLimit": 1800, "brokerLimit": 1600}
}
```

Числа лимитов должны соответствовать выбранному тестовому installed policy. QA-инсталляция до запуска содержит подписанный F7 Host CLEAN7, v5 split approval, F6→F7 marker и broker checkpoint, schema5 SQLite, подписанную deny policy, старую v1 очередь с настоящим ciphertext, пустой v2 stream и правильные W05 ACL/metadata. Обычный Relay остановлен. Никаких production credentials или живых профилей.

Тест под LocalSystem удерживает один enrolled launch fence: проверяет stopped SCM, пинит installed image/room, выполняет первый park и одноразовый W05 Server snapshot verifier, закрывает первый процесс и capabilities, повторно сверяет Host, открывает новые capabilities, делает второй park и закрывает его **без запуска пользовательского Relay**. Хеш всех исходных файлов room (до 64 MiB/512 файлов) должен совпасть до и после. Старый v1 ciphertext и точные stream limits дополнительно проверяются Server fixture inspector до и после этого теста. Повторить с неверным physical digest, сменой F7 head, потерянным checkpoint и старым поколением: каждый случай закрыт, Community запускается только в совместимом режиме без Relay.

Локальный прогон без fixture проверяет лишь Windows native unit/MAC и parked named-pipe process. Он не подтверждает SCM handoff, NTFS ACL, snapshot copy, сохранность очереди или установленный клиент. Результат установленной проверки привязать к SHA Manager и Server, SHA установленных exe и одноразовому QA root; записывать только коды этапов, без ключей, путей и ciphertext.
