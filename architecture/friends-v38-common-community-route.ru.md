# В38: адресное подтверждение общего Community

Решение владельца от 29 декабря 2026 года заменяет прежнюю отсрочку EAR-22:
В38 обязателен для первого релиза. До доказательства независимой свежести
Community authority, клиентской проверки и нативной приёмки маршрут остаётся
закрытым; решение о включении не ослабляет эти требования.

`proveCommonCommunity` принимает через существующий HTTPS mailbox запрос с
подписями двух точных Community-устройств. Relay проверяет текущие membership,
grants, roster, двусторонний маршрут и TLS-привязанный credential заявителя.
Все проверки выполняются в одной транзакции под Host fence; ответ передаётся до
снятия fence. Неизвестные и повторённые поля отклоняются. Отказ не раскрывает
членство.

Relay доказывает только общий Community и два согласия. Идентификатор или
отпечаток эпизода дружбы, как и исходные доказательства дружбы, в Relay не
передаются. Клиент должен сам проверить оригинальные подписанные доказательства
и актуальное закрытие эпизода до отображения общего Community. Ответ Relay
сам по себе не подтверждает дружбу.

Клиентский модуль `friends-common-community-host-proof.cjs` проверяет точную
подпись краткоживущего Host artifact по независимо закреплённому ключу и
связывает полный запрос двух согласий с ответом, поколением Relay и сроком. Формат совпал с фиксированным
вектором Go Server и Linux Manager. Квалификационный путь теперь проверяет две
подписи Community-устройств и принятый эпизод дружбы через доверенные callbacks.
Штатные источники callbacks, карточка Community, закрепление ключа Host и
проверка установленного клиента остаются открытыми.

Штатный Relay не устанавливает Host witness свежести Community authority и потому
закрывает этот маршрут отказом. Linux Manager получил необратимый маркер первой
активации и проверяющий read-only вызов через закреплённые Server-процесс,
образ и том. Есть явное долговременное намерение активации и helper genesis
на основном writer, но штатный launcher ещё не вызывает их и не подключает
guard ко всем мутациям Community authority. Разовое
копирование `protected_policy` в Manager не защищает от последующей мутации и
отката. Более того, одно совпадение policy head не доказывает свежесть
membership/admission: они могут измениться без новой ревизии policy. При
изменении Community authority раскрытие должно закрываться до независимого
обновления полного authority projection.

Для включения нужны: полный Host transition, клиентская проверка дружбы и
согласия, отказ после revoke/restore/rollback, установленный Server/Manager и
сквозной внешний pinned HTTPS. Положительные тесты с внедрёнными провайдерами
не являются доказательством штатного включения.

## Аудит источников полномочий

Адресный тест `TestCommonCommunityTwoCurrentMembersAndRevocation` подтверждает:
`RedeemInvite` добавляет допустимого приглашённого участника, сохраняя прежний
подписанный policy head. Поэтому policy-only floor не может быть свидетелем
всех оснований В38.

Для полного Host projection нужно покрыть как минимум следующие пути записи:

| Состояние | Путь записи |
| --- | --- |
| Policy и её подписи | `internal/access/store.go` (`installInitialState`, `change/persistChange`); `policy_proofs.go` (`commitPolicyInTransaction`, все три публичных CommitPolicy-варианта) |
| Приглашённые участники и ключи | `internal/access/invites.go` (`CreateInvite`, `RevokeInvite`); `invite_admissions.go` (`RedeemInvite`) |
| Идентичность и выход участника | `internal/access/member_departure.go`, `device_binding.go`, `owner_transfer.go`, `profile_linking.go`, `recovery_device.go`, `recovery_policy.go`; также запись `devices` и импортных привязок вне `internal/access` |
| Производные Relay-полномочия | `internal/relaypolicy/community.go` (выдача и окончание membership), `grants.go` (выдача и отзыв), `profile_ban.go`, `grant_expiry.go`, `membership_relay_roster.go` |

Снимок `protected_policy` дополнительно меняют `epoch_store.go`, `messages.go`
и `poll_results.go` без обязательной новой ревизии policy. Перед подключением
witness надо классифицировать их влияние на В38 и закрепить полную схему
проекции тестами. Прямых `tx.Commit` в `internal/access` сейчас 45; охват
только HTTP policy endpoint не закрывает другие переходы.

Нужен общий порядок для каждой значимой мутации: Host `PREPARE` перед SQLite
commit, проверяемый SQLite commit с точным operation ID и проекцией, затем
Host `FINALIZE`. Host должен помечать runtime как незавершённый до запуска
Server; при потере IPC В38 закрывается, а Community продолжает работу. После
рестарта незавершённый runtime или неоднозначный commit нельзя автоматически
признать свежим по совпадению старого policy head. Общий fence удерживается
до передачи ответа клиенту. Этот контракт пока не реализован; штатный
`proveCommonCommunity` остаётся закрытым.
