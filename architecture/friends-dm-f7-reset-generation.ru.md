# F7: baseline нового поколения после reset

Статус: проектный контракт, **не разрешает production reset или запуск Relay**. Он нужен для согласования Server/Manager и нативной проверки. Текущий код сохраняет `minimumProtocol=7` при `CommitReset` и закрывает Relay нового поколения, поскольку прежние F4–F7 markers относятся к старому поколению.

## Переход

1. Оператор вызывает существующий защищённый `StageReset → AuthorizeReset → CommitReset`. Host journal фиксирует точный старый head, новый случайный `relayId`, `generation`, head ревизии 1 и operation ID. Минимальный protocol остаётся 7. До завершения всей процедуры Relay закрыт; Community может запускаться только на совместимом Server.
2. Старые migration markers, capacity approval, broker checkpoint, очередь, grants, credentials и issuer key ID остаются историческими. Ни одна запись со старым `relayId` или `generation` не служит доказательством запуска нового поколения и не копируется в него.
3. Новый Host-MAC `generation-baseline-v7` связывает: версию/domain, project, новый relay/generation, reset operation и старый head для lineage, новый committed head, точный SHA-256 совместимого Server image, новый issuer key ID, digest подписанного capacity/deny policy нового поколения, digest пустой физической конфигурации v1/v2 и nonce. Запись создаётся только после проверки нового SQL head/schema5, пустых новых broker streams и подписанной политики. Durable Host write должен предшествовать разрешению запуска.
4. Startup требует совпадения baseline с Host journal, SQL, новым policy и read-only physical broker verification. Live Host issuer требует тот же baseline, CLEAN7, pinned Server/runtime и свежий broker status. Отсутствие или неоднозначность любого доказательства оставляет Relay в карантине.
5. Повтор reset с тем же operation ID проверяет и возвращает точную запись; другой reset не переписывает baseline. Сбой до baseline оставляет Relay закрытым. Старые ciphertext и grants никогда автоматически не переносятся; пользователи проходят повторную авторизацию.

Текущий F7 broker migration marker доказывает переход F6→F7 **внутри одного поколения**. Он не является baseline после `CommitReset`. Перед реализацией нужны общий Server reset projection, отдельный MAC domain, согласованные точные поля и порядок, crash/retry tests, Windows SCM/Compose native gates. До них новый baseline не выпускается и production reset после F7 остаётся выключенным.
