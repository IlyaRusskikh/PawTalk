# F7: подтверждаемая Host цепочка после передачи права

Статус: выключенный квалификационный контракт. Один текущий `relay_friend_decision_heads` не доказывает, что старый head ожидающего события является предком нового head.

При каждом завершённом handoff Server атомарно добавляет защищённую неизменяемую строку lineage вместе со сменой текущего head. Точный JSON строки, в порядке полей:

```
{version:1,
 scope:{relayId,generationId,requesterId,recipientId,requestId,requestDigest},
 predecessorProtocol,originProtocol,fromEpoch,toEpoch,
 predecessorHead,successorHead,rosterHead,
 intent,requesterAck,confirmation}
```

`intent`, `requesterAck`, `confirmation` — оригинальные канонические подписанные proof bytes. `predecessorHead=intent.predecessor`, `successorHead=SHA256(confirmation)`, `requesterAck.intentDigest=SHA256(intent)`, `confirmation.transferDigest=SHA256(intent)`, `confirmation.requesterAckDigest=SHA256(requesterAck)`. Хеши считаются по точным каноническим JSON-байтам исходных proofs, не по пересказу. Для новых звеньев `originProtocol=7`, signed `predecessorProtocol=6|7`; звено F6 после F7 запрещено. Исторический F6 proof проверяется только своим доменом. Предел 16 переходов, epoch 1…17, строка не более 8192 байт.

Host read worker начинает с текущего защищённого head и проходит назад по уникальным predecessor/successor до head старого fence, проверяя каждую исходную подпись, requester ACK, successor confirmation, тип протокола, pinned signed roster/holder proof, точный request/scope, grant, phase и непрерывность эпох. Строки входят в authority projection и сохраняются до generation reset, в том числе после `CLOSED`. Отсутствие звена, конфликтующая ветка, откат head, неподтверждённый successor, смена request, блокировка или отзыв закрывают наблюдение отказом. Поступивший от клиента wrapper не является источником Host lineage.

Pending fence сохраняет свои исходные event/audience/head commitments и прежние signed receipts при handoff. Новая строка lineage доказывает, что старый decision head остаётся предком текущего; она не заменяет квитанции ни одного исторического holder. При невозможности атомарно зафиксировать handoff и lineage передача не завершается; старое событие не объявляется доставленным. Семантический тип `shorten/withdraw` отсутствует в Host строке и остаётся внутри E2EE; внешний Relay transcript ещё требует отдельной приёмки.

Клиентский структурный вектор F6→F7 handoff с синтетическими подписями имеет SHA-256 канонической строки `bd69915215c42e42fb266f9bbd3ab8572f581ea4f2d3914cd9cdba189d9bebb0`. Он проверяет порядок/связь digest, не подлинность. Server обязан воспроизвести его Go-тестом и отдельно проверить реальные Ed25519 подписи и Host projection. До этого production route остаётся OFF.
