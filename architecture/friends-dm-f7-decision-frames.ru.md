# F7: подписанные звенья решения по ожидающему запросу

Статус: контракт для реализации и проверки; production route остаётся выключенным. F5/F6-проверка и её signed bytes не меняются.

## Происхождение

Сохранённое звено F6 имеет `originProtocol=6` во внешней типизированной записи и проверяется **только** прежним F6 frame. Под CLEAN7 любое новое звено имеет JSON `version:2,originProtocol:7` и проверяется **только** новым v7 frame. Для не первого звена обязательно `predecessorProtocol:6|7`; оно подписано вместе с exact digest предшественника. F6→F7 допустим только при доказанной Host ancestry и текущем head. Попытка проверить одну подпись несколькими доменами запрещена.

Фрейм использует общий `signatureFrame` с length-prefixed UTF-8 полями. Для `genesis`, `transfer`, `confirm`, `close`, `accept` префикс:

```
"pawtalk-friends-preaccept-decision-v2", kind, "2", "7",
genesis ? "0" : decimal(predecessorProtocol),
JSON.stringify([localProfileId,peerProfileId,requestId,requestDigest])
```

После него следуют прежние F6 поля, **в том же порядке**:

| kind | signed fields after prefix |
| --- | --- |
| `genesis` | `holderDeviceId,holderDeviceKey,rosterHead,issuedAtMs,expiresAtMs` |
| `transfer` | `fromEpoch,toEpoch,fromDeviceId,toDeviceId,toDeviceKey,rosterHead,predecessor,issuedAtMs,expiresAtMs` |
| `confirm` | `transferDigest,requesterAckDigest,deviceId,issuedAtMs` |
| `close` | `epoch,deviceId,predecessor,issuedAtMs` |
| `accept` | `epoch,deviceId,decisionHead,resolutionDigest,issuedAtMs` |

ACK отправителя использует отдельный фрейм:

```
"pawtalk-friends-preaccept-decision-ack-v2", "2", "7",
decimal(predecessorProtocol), requestId, requestDigest, intentDigest,
fromEpoch, toEpoch, fromDeviceId, toDeviceId, predecessor, issuedAtMs
```

Его JSON имеет `kind:"handoff-ack"`; это **тип звена цепочки**, не семантический тип `shorten/withdraw`. Внешние Relay event IDs, credential, TTL, Signal wire type и ответы для `shorten/withdraw` должны оставаться одинаковыми по правилам privacy gate. Семантический тип события присутствует только внутри E2EE.

Строгий порядок JSON для v7: `genesis={version,originProtocol,scope,holderDeviceId,holderDeviceKey,rosterHead,issuedAtMs,expiresAtMs,signature}`; для остальных proof `version,originProtocol,predecessorProtocol,scope`, затем поля соответствующей строки таблицы и `signature`; ACK `version,originProtocol,predecessorProtocol,kind`, затем поля ACK и `signature`. Максимум 2048 байт на proof. Подписант берётся из защищённого исходного запроса или доказанного roster/предыдущего holder; ключ в одном JSON сам себя не авторизует.

Текущий предел цепочки — 16 передач, epoch 1…17. Новое звено требует текущие grant, roster, Host head, exact predecessor, bounded lifetime и quota. Для закрытой исторической цепочки подписи должны оставаться проверяемыми после expiry, без открытия нового допуска.

## Долговременное доказательство roster

`relay_session_roster_history` оставляет лишь 16 последних ревизий и потому не является достаточным источником для долгоживущего `CLOSED`. При первом допуске каждого referenced `rosterHead` Server закрепляет исходный подписанный roster/holder proof в отдельной защищённой записи, входящей в Host authority projection. Новое звено с другим head закрепляет и его точный proof. Pin не берётся из `evidence_json` без независимой проверки, не переносит приватные ключи и сохраняется до generation reset, включая закрытые события. Отсутствие pin, несовпадение ключа устройства или недоказанная ancestry закрывают F7 отказом. Бюджет pin ограничен; при исчерпании новые переходы ждут безопасного reset, старые доказательства не удаляются ради места.

## Вектор

Детерминированный Client `transfer` из typed F6 predecessor (`predecessorProtocol=6`), seed подписанта `0x33`×32, public key `F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4`. SHA-256 подписанного frame: `b8bd029a9ca36463b96061acf13baabb979aa348f30a4f8f72342ed5d549ac33`; Ed25519 signature: `4onwFQay2-1WTmZNtRjlqB4Moy9GUkozy1LEIOnxQ4Rp8ce00VQjetvUEMX6YwHHyfrsbG42BUl6RjwvQgN4BA`. Точный scope/fields и отказы при смене predecessor protocol находятся в Node/Go тестах.

Открытые gates: Server v7 parser/verifier и Host projection/issuer, pinned roster budget/rollback/reset, Client protected lifecycle, полный круг исторических устройств, native Signal/HTTPS privacy transcript и installed Client. Этот codec сам по себе не включает функцию.
