# В38: внутренний контракт согласия для офлайн-подтверждения

Статус: **внутренний Server/Host блок**. Публичный endpoint, клиентская проверка и установленный сценарий ещё не подключены. Запрещено считать эти структуры готовым API или включать карточку на основании одного ответа SQLite.

## Подписанное действие

`relaySharedCommunityConsentAction` (`membership_relay_common_community_consent.go`) сериализуется в JSON с полями `version`, `serverId`, `cutoverDigest`, `relayId`, `generationId`, `ownerFriendsProfileId`, `peerFriendsProfileId`, `friendsDeviceId`, `friendsRosterHead`, `communityProfileId`, `communityDeviceId`, `grantId`, `purpose`, `state`, `revision`, `issuedAtMs`, `expiresAtMs`, `friendsSignature`, `communitySignature`. `version=1`, `purpose=shared-community-card-v1`, `state=active|revoked`. Для `active` нужны обе подписи; для `revoked` только подпись текущего Friends-устройства, а `communityDeviceId`, `grantId` и `communitySignature` пусты. Подписывается точная направленная пара. Revision начинается с 1 и монотонно растёт. Старое действие не может отменить отзыв.

Канонический frame — `SignatureFrame` из `internal/access/wire.go`: каждое UTF-8 поле предваряется 4-байтовой длиной big-endian. Последовательность полей: домен `pawtalk-shared-community-consent-v1`, затем все перечисленные поля от `version` до `expiresAtMs`, исключая две подписи. Числа — десятичные ASCII без ведущих нулей. Подписи Ed25519 над **теми же байтами**, формат base64url без padding. `actionDigest = SHA-256(SignatureFrame("pawtalk-shared-community-consent-action-v1", frame-as-bytes, friendsSignature, communitySignature))`, lowercase hex.

Фиксированные векторы и seed ключей находятся в `TestSharedCommunityConsentWireVectors`. Для `active` SHA-256 frame `72d9b40c4ad4747687e9990003b0704aad898a89d47259a9e0115bc3758d671f`, action digest `c7bde41c376a0d7ef2111ce7154bfa4ebd004f50626da3584d5f2d1b09cbfad7`. Для `revoked` соответственно `46232dbb26de7929ce686dfb771f60e0f61435a24257ebe28aeaa99f10b4ce0c` и `8387e6c5aaee163ab94c4df955ce7ef529e1af133ecdf09468bfd280fadbda40`.

Ключ ledger включает `relay_id` и `generation_id`: новое поколение требует новых подписей и revision 1. Согласие прежнего поколения не действует даже при повторном использовании остальных идентификаторов.

## Офлайн-запрос и proof

`relayCommonCommunityStoredRequest` v3 содержит `version=3`, `request` в форме существующего v2 `relayCommonCommunityRequest`, `firstRevision`, `secondRevision`. У обеих сторон `request.first.signature` и `request.second.signature` пусты: согласие уже записано отдельно. `requestDigest = SHA-256(SignatureFrame("pawtalk-common-community-stored-request-v3", "3", v2-request-frame-as-bytes, firstRevision-as-decimal, secondRevision-as-decimal))`. Ответ `relayCommonCommunityStoredProof` содержит `version`, `requestDigest`, `nonce`, `first`, `second`, `firstRevision`, `secondRevision`, `expiresAtMs`, `authorityHead`. Две строки ledger должны быть активны и точно совпадать по ревизии, Friends-устройству/roster, Community-устройству и grant. После проверки сверяются текущие roster, grant, Community membership и policy.

Вызывающий маршрут обязан независимо получить Host head и Community policy floor, проверить текущий guard, билатеральный маршрут и аутентификацию заявителя **до выдачи**. Стоковый HTTP handler пока не вызывает v3. Публичный endpoint, подписанный Host attestation, коды отказа, формат защищённого ответа и клиентские проверки ещё требуют отдельной реализации; текущие ошибки внутреннего проверяющего намеренно обобщены как `common Community disclosure denied`. Не выводить из этого документа выдуманный wire endpoint.

Consent ledger включён в Host authority projection и mutation marker. Доступность обычной Community при сбое Host сохраняется. Строгий writer откатывает всё действие согласия при ошибке Host PREPARE. Если ошибка случилась после SQLite commit, но до Host FINALIZE, запись остаётся неоднозначной, guard закрывается и положительный ответ не выдаётся. Согласие считается подтверждённым только после FINALIZE и повторной проверки чистого guard. База, восстановленная до отзыва при сохранившемся Host head, не может выдать v3 proof.
