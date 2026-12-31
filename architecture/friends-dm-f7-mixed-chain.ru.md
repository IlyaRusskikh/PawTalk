# F7: каноническая смешанная цепочка F6→F7

Статус: формат для квалификации; Host issuer и production-маршрут остаются выключенными.

Историческая защищённая Client-запись F6 имеет `{version:1,scope,genesis,transfers,pending,closure}`. Её подписанные proof JSON сохраняются побайтно. Для F7 Host evidence используется новый контейнер с точным порядком полей:

```
{version:2,scope,genesis,transfers,pending,closure}
genesis = {originProtocol,proof}
transfers[] = {originProtocol,intent,requesterAck,confirmation}
pending = null | {originProtocol,intent,requesterAck}
closure = null | {originProtocol,proof}
```

У старого F6 `pending` бывает одним `intent` или `{intent,requesterAck}`. Контейнер приводит его к `{originProtocol:6,intent,requesterAck:null|proof}`. Старый `closure` оборачивается `{originProtocol:6,proof}`. Это не меняет ни одного signed proof и не переподписывает прошлые решения.

Для каждого старого звена `originProtocol=6`, внутри остаётся JSON `version:1` без нового поля. Оно проверяется исключительно старым F6 доменом. Для нового звена `originProtocol=7`, внутри proof `version:2,originProtocol:7,predecessorProtocol:6|7` и подпись F7 домена. После первого F7 звена F6 звено уже недопустимо. `predecessorProtocol` нового transfer/ACK/confirm совпадает с `originProtocol` предшествующего подтверждённого звена. Новый digest predecessor указывает на SHA-256 **исходного канонического signed proof**, а не на wrapper. Проверенный Host lineage/head должен подтверждать тип и digest каждого перехода: значение `originProtocol` из JSON само по себе полномочий не даёт.

`scope` и порядок элементов `transfers` неизменны. `pending` не сосуществует с `closure`. Предельная длина — 16 transfer, вся запись не более 32 768 байт. `CLOSED` и исторические signed proofs остаются проверяемыми после expiry, но не открывают новый допуск. Подлинные ключи и подписанные roster snapshots берутся из защищённого pin в Host authority projection; данные в wrapper не могут самостоятельно авторизовать участника.

Структурный Node-вектор F6 genesis → F7 transfer (синтетические подписи, **не** криптографическое доказательство): SHA-256 канонического wrapper JSON `317e9ec7a679b8176ce2497c4035fd2dc5c3c5edd5db7dc1c3fdb63f5e1e483c`. Клиентский тест проверяет сохранение JSON старого proof, pending-null, CLOSED, порядок и отказ при смене typed predecessor. Серверный тест должен воспроизвести этот digest с тем же точным JSON, а затем отдельно проверить настоящие подписи и Host ancestry.
