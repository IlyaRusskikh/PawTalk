"""Shared host CLI. Windows checks Manager availability independently of auto-install."""
import argparse
import importlib
import contextlib
import hashlib
import secrets
import io
import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path
from types import SimpleNamespace
from . import bundles, preflight, release
from .config import DEFAULTS, atomic, lock, read_config, write_config, save, remove, validate, source_file, valid_checkpoint_id
from .controller import Controller, RelayResetProposalChanged, read_relay_overview, read_relay_reset_progress, read_relay_reset_result_by_id, read_windows_relay_overview
from .native import WindowsBackupCheckpointError
from .runtime import run
from .platforms import WINDOWS, TerminalMaintenance, WindowsConsole, admin, default_root, host, protect

MESSAGES = {
 'confirm':('Продолжить? [y/N]: ','Continue? [y/N]: '),
 'ip':('Подтвердите публичный IPv4','Confirm public IPv4'),
 'port':('Основной порт','Base port'),
 'chat':('Лимит истории, МиБ (0 = без ограничения)','History limit, MiB (0 = unlimited)'),
 'auto':('Включить автоматическое обновление сервера? (да/нет)','Enable automatic server updates? (yes/no)'),
 'auto_manager':('Включить автоматическое обновление Manager? (да/нет)','Enable automatic Manager updates? (yes/no)'),
 'invitation_unavailable':('Сервер уже настроен. Приглашения создают администраторы и модераторы в клиенте.','This server is already initialized. Administrators and moderators create invitations in the client.'),
 'updates':('Сквозное шифрование обязательно; ключ создаст клиент первого администратора. Обновление сервера прерывает звонок. Автообновление включает сервер и средство его обслуживания.','End-to-end encryption is mandatory; the first administrator client creates the key. Server updates interrupt calls. Automatic updates include the server and its maintenance tool.'),
 'docker':('Установить Docker из официального apt-репозитория?','Install Docker from its official apt repository?'),
 'installed':('Сервер установлен. Вступите по одноразовой ссылке первого администратора; она действует 24 часа.','Server installed. Join using the single-use first administrator link; it expires in 24 hours.'),
 'invitation':('Приглашение (вставьте только следующую строку в клиент):','Invitation (paste only the next line into the client):'),
 'existing':('Существующая комната сохранена; данные не сброшены.','Existing room preserved; data retained.'),
 'external':('Локальная проверка не подтверждает внешний TCP/UDP и голос из другой сети.','Local checks do not verify external TCP/UDP or voice from another network.'),
 'error':('Ошибка выполнения.','Operation failed.'),
 'download_error':('Не удалось скачать файлы с {host} после {attempts} попыток. Проверьте доступ к GitHub через вашу сеть/VPN и повторите установку.', 'Could not download files from {host} after {attempts} attempts. Check GitHub access through your network/VPN and retry installation.'),
 'changed':('Изменения применены.','Changes applied.'),
 'unchanged':('Изменений нет.','No changes.'),
 'restore':('Восстановить копию? Работающая комната будет остановлена.','Restore backup? The running room will stop.'),
 'restore_freshness':('Для обнаружения отката ролей и отзывов устройств нужны сохранившиеся проверяемые сведения новее копии.',
                      'Detecting rolled-back roles and device revocations requires surviving verifiable evidence newer than the backup.'),
 'uninstall':('Остановить комнату и таймеры? Данные и настройки сохранятся.','Stop room and timers? Data and settings will be kept.'),
 'healthy':('Работает','Healthy'),'unhealthy':('Ошибка проверки здоровья','Unhealthy'),
 'starting':('Запускается','Starting'),'unknown':('Состояние неизвестно','Unknown state'),
 'invalid_bool':('Введите да или нет (также принимаются yes/no и true/false).','Enter yes or no (true/false also accepted).'),
 'invalid_ip':('Введите корректный IPv4-адрес.','Enter a valid IPv4 address.'),
 'invalid_port':('Введите порт от 1024 до 65532.','Enter a port from 1024 to 65532.'),
 'invalid_chat':('Введите целое число от 0 до 1048576 МиБ.','Enter an integer from 0 to 1048576 MiB.'),
 'stop':('Остановить сервер? Текущие звонки прервутся.','Stop the server? Active calls will disconnect.'),
 'migration_prepare':('Остановить сервер и подготовить миграцию защищённого доступа?','Stop the server and prepare protected-access migration?'),
 'migration_activate':('Переключить сервер на API 3 после проверки подписи владельца?','Switch the server to API 3 after verifying the owner signature?'),
 'migration_rollback':('Восстановить резервную копию до миграции?','Restore the backup from before migration?'),
 'tui_backup_confirm':('Для создания копии работающий сервер временно остановится. Текущие звонки прервутся.','Creating a backup temporarily stops a running server and disconnects active calls.'),
 'tui_terminal':('Откройте интерактивный терминал. Для SSH выделите TTY (ssh -t).','Use an interactive terminal. For SSH, allocate a TTY (ssh -t).'),
 'tui_status':('Сервер {server} · Manager {manager} · {status}','Server {server} · Manager {manager} · {status}'),
 'tui_uninstalled':('Сервер не установлен.','Server is not installed.'),
 'tui_stopped':('Остановлен','Stopped'),
 'tui_refresh':('Обновить состояние','Refresh status'),
 'tui_relay':('DM Relay','DM Relay'),
 'tui_relay_community':('Community: {status}','Community: {status}'),
 'tui_relay_host':('Запись хоста: {status}','Host record: {status}'),
 'tui_relay_supervisor':('Служба хоста: {status}','Host service: {status}'),
 'tui_relay_service_active':('активна','active'),
 'tui_relay_service_inactive':('остановлена','stopped'),
 'tui_relay_service_failed':('сбой','failed'),
 'tui_relay_service_changing':('меняет состояние','changing state'),
 'tui_relay_service_unregistered':('не зарегистрирована','not registered'),
 'tui_relay_service_unavailable':('нет подтверждённых сведений','no confirmed status'),
 'tui_relay_service_unsupported':('управление здесь недоступно','controls unavailable here'),
 'tui_relay_register':('Зарегистрировать службу Relay','Register Relay service'),
 'tui_relay_start':('Запустить общий Server с Relay','Start shared Server with Relay'),
 'tui_relay_stop':('Остановить службу полномочий Relay','Stop Relay authority service'),
 'tui_relay_restart':('Перезапустить общий Server с Relay','Restart shared Server with Relay'),
 'tui_relay_checkpoint-room':('Остановить Server и создать архив','Stop Server and create recovery archive'),
 'tui_relay_publish-room-checkpoint':('Проверить или завершить публикацию архива','Verify or finish archive publication'),
 'tui_relay_prepare-room-candidate':('Подготовить отдельную копию Community','Prepare a separate Community copy'),
 'tui_relay_verify-room-candidate':('Перепроверить подготовленную копию Community','Recheck the prepared Community copy'),
 'tui_relay_select-room-candidate':('Выбрать подготовленную копию Community','Select the prepared Community copy'),
 'tui_relay_checkpoint-room_confirm':('Manager остановит Community и Relay и создаст парный архив. Звонки прервутся. Продолжить?',
                                      'Manager will stop Community and Relay and create a paired archive. Calls will be interrupted. Continue?'),
 'tui_relay_publish-room-checkpoint_confirm':('Manager проверит остановленный Server и архив операции {operation}. Продолжить?',
                                             'Manager will verify the stopped Server and the archive for operation {operation}. Continue?'),
 'tui_relay_prepare-room-candidate_confirm':('Manager подготовит отдельную копию Community из архива {operation}. Выбор тома останется прежним. Продолжить?',
                                             'Manager will prepare a separate Community copy from archive {operation}. The selected volume stays in place. Continue?'),
 'tui_relay_verify-room-candidate_confirm':('Manager сверит подготовленную копию Community с архивом {operation}. Продолжить?',
                                            'Manager will check the prepared Community copy against archive {operation}. Continue?'),
 'tui_relay_select-room-candidate_confirm':('Manager заменит выбранный том Community копией из архива {operation}. Исходный том сохранится, Server останется остановленным, Relay перейдёт в карантин. Продолжить?',
                                            'Manager will select the Community copy from archive {operation}. The original volume is kept, Server stays stopped, and Relay is quarantined. Continue?'),
 'tui_relay_candidate_prepared':('Отдельная копия Community подготовлена. ID контрольной точки: {operation}',
                                 'Separate Community copy prepared. Checkpoint ID: {operation}'),
 'tui_relay_candidate_verified':('Подготовленная копия Community прошла повторную проверку. ID контрольной точки: {operation}',
                                 'Prepared Community copy rechecked. Checkpoint ID: {operation}'),
 'tui_relay_candidate_selected':('Копия Community выбрана. Relay в карантине. ID контрольной точки: {operation}',
                                 'Community copy selected. Relay is quarantined. Checkpoint ID: {operation}'),
 'tui_relay_candidate_unconfirmed':('Действие с копией Community не подтверждено. Обновите состояние перед повтором.',
                                    'The Community copy operation is unconfirmed. Refresh its status before retrying.'),
 'tui_relay_archive_published':('Парный архив опубликован. ID контрольной точки: {operation}',
                                'Recovery pair published. Checkpoint ID: {operation}'),
 'tui_relay_archive_retired':('Server остановлен. Публикацию можно завершить по ID контрольной точки: {operation}',
                              'Server stopped. Publication can be finished with checkpoint ID: {operation}'),
 'tui_relay_archive_retirement-unconfirmed':('Остановка Server не подтверждена. Проверьте его состояние и контрольную точку {operation} перед перезапуском.',
                                             'Server retirement is unconfirmed. Check its state and checkpoint {operation} before restarting.'),
 'tui_relay_archive_not-ready':('Manager не начал захват. Обновите состояние Relay и повторите попытку.',
                                'Manager did not start capture. Refresh the Relay status and try again.'),
 'tui_relay_archive_unconfirmed':('Результат операции не подтверждён. Проверьте состояние Server и архива перед перезапуском.',
                                  'The operation outcome is unconfirmed. Check Server and archive status before restarting.'),
 'tui_relay_register_confirm':('Manager зарегистрирует локальную службу Relay. Запуск выполняется отдельным действием.',
                               'Manager will register the local Relay service. Starting it is a separate action.'),
 'tui_relay_start_confirm':('Manager перезапустит Server для подключения Relay. Текущие звонки могут прерваться.',
                            'Manager will restart Server to attach Relay. Active calls may disconnect.'),
 'tui_relay_restart_confirm':('Manager пересоздаст общий Server с Relay. Community и звонки временно прервутся; доступность Relay проверяется отдельно. Продолжить?',
                              'Manager will recreate the shared Server with Relay. Community and calls will be interrupted; Relay availability is verified separately. Continue?'),
 'tui_relay_stop_confirm':('Manager остановит службу полномочий Relay. Это не остановка общего Server; Relay должен закрыться при потере связи с Host. Доступность Community и Relay проверьте отдельно. Продолжить?',
                           'Manager will stop the Relay authority service. This does not stop the shared Server; Relay must close when Host contact is lost. Check Community and Relay availability separately. Continue?'),
 'tui_relay_action_changed':('Условия изменились. Проверьте обновлённое состояние перед действием.',
                             'Conditions changed. Review the updated status before acting.'),
 'tui_relay_reset-generation':('Восстановить Relay…','Recover Relay…'),
 'tui_relay_resume-generation':('Продолжить восстановление Relay…','Resume Relay recovery…'),
 'tui_relay_reset-generation_confirm':('Восстановить Relay, создав новое поколение вместо {generation}? Старая очередь, вложения и допуски будут изолированы. Клиентам потребуется повторная авторизация; локальная история сообщений сохранится. Если Community работает, текущие звонки прервутся.',
                                       'Recover Relay by creating a new generation in place of {generation}? The old queue, attachments and grants will be isolated. Clients must reauthorize; local message history will remain. If Community is running, active calls will disconnect.'),
 'tui_relay_resume-generation_confirm':('Продолжить ранее подтверждённое восстановление Relay для поколения {generation}? Старая очередь останется изолированной. Если Community работает, текущие звонки прервутся.',
                                        'Resume the previously confirmed Relay recovery for generation {generation}? The old queue will remain isolated. If Community is running, active calls will disconnect.'),
 'tui_relay_reset_finished':('Сброс поколения записан. Для доставки нужен новый допуск.','Generation reset recorded. Delivery requires new authorization.'),
 'tui_relay_reset_windows':('В Windows Manager доступен просмотр состояния и журнала восстановления. Сброс поколения через Windows Manager недоступен.',
                            'Windows Manager can display the host record and recovery history. Generation reset through Windows Manager is unavailable.'),
 'tui_relay_control_finished':('Команда службы выполнена. Состояние доставки проверяется отдельно.',
                               'The service command completed. Delivery status is checked separately.'),
 'tui_relay_registration_finished':('Служба зарегистрирована. Для запуска выберите отдельное действие в обзоре.',
                                    'The service is registered. Use the separate start action in the overview.'),
 'tui_relay_guide_unsupported':('Локальная проверка Relay недоступна на этой платформе.',
                              'Local Relay inspection is unavailable on this platform.'),
 'tui_relay_guide_windows':('В этом терминале доступны запись хоста и журнал восстановления. Проверьте локальные сведения или передайте код диагностики оператору.',
                          'This terminal can read the host record and recovery history. Check the local evidence or share the diagnostic code with the operator.'),
 'tui_relay_live':('Режим, приём и доставка Relay не подтверждены.','Relay mode, intake and delivery are unconfirmed.'),
 'tui_relay_modes':('На {time} UTC · Цель: {desired} · Факт: {applied}','At {time} UTC · Goal: {desired} · Applied: {applied}'),
 'tui_relay_mode_running':('работа','running'),
 'tui_relay_mode_paused-ingress':('пауза приёма','intake paused'),
 'tui_relay_mode_stopped':('остановка','stopped'),
 'tui_relay_mode_disabled':('отключён','disabled'),
 'tui_relay_mode_unknown':('не подтверждён','unconfirmed'),
 'tui_relay_intake_pause':('Приостановить приём','Pause intake'),
 'tui_relay_intake_resume':('Возобновить приём','Resume intake'),
 'tui_relay_intake_pause_confirm':('Уже принятые сообщения останутся доступными для доставки. Приём новых сообщений приостановится.',
                                    'Accepted messages will stay eligible for delivery. Intake of new messages will pause.'),
 'tui_relay_intake_resume_confirm':('Relay снова будет принимать новые сообщения.','Relay will accept new messages again.'),
 'tui_relay_intake_pause_applied':('Приём приостановлен.','Intake paused.'),
 'tui_relay_intake_resume_applied':('Приём возобновлён.','Intake resumed.'),
 'tui_relay_intake_unconfirmed':('Relay не подтвердил изменение. Проверьте текущий режим.','Relay did not confirm the change. Check the current mode.'),
 'tui_relay_delivery_unconfirmed':('Доставка Relay не подтверждена.','Relay delivery is unconfirmed.'),
 'tui_relay_health_healthy':('Relay исправен','Relay healthy'),
 'tui_relay_health_degraded':('Работа Relay нарушена','Relay degraded'),
 'tui_relay_health_quarantined':('Relay в карантине','Relay quarantined'),
 'tui_relay_pressure_normal':('нагрузка в норме','normal pressure'),
 'tui_relay_pressure_constrained':('нагрузка ограничена','constrained'),
 'tui_relay_pressure_over-limit':('лимит превышен','over limit'),
 'tui_relay_control_unavailable':('Управление службой Relay здесь недоступно.','Relay service controls are unavailable here.'),
 'tui_relay_pause_unavailable':('В Manager нельзя приостановить приём.','Manager cannot pause intake.'),
 'tui_relay_journal':('Журнал Relay','Relay journal'),
 'tui_relay_inventory':('Действующие допуски','Active grants'),
 'tui_relay_inventory_empty':('Нет действующих допусков.','There are no active grants.'),
 'tui_relay_inventory_changed':('Список недоступен или изменился. Откройте его заново.','The list is unavailable or has changed. Open it again.'),
 'tui_relay_inventory_next':('Следующая страница','Next page'),
 'tui_relay_inventory_as_of':('Допуски на {time}','Grants as of {time}'),
 'tui_relay_inventory_entry':('Допуск {grant}\nОснование — {source}. Выдан {issued}. Действует до {expires}.',
                              'Grant {grant}\nSource — {source}. Issued {issued}. Expires {expires}.'),
 'tui_relay_inventory_source_1':('оператор Relay','Relay operator'),
 'tui_relay_inventory_source_2':('участие в Community','Community membership'),
 'tui_relay_inventory_source_3':('делегированный допуск','delegated grant'),
 'tui_relay_journal_empty':('Нет сохранённых наблюдений.','No stored observations.'),
 'tui_relay_journal_unavailable':('Текущее наблюдение недоступно.','The current observation is unavailable.'),
 'tui_relay_journal_partial':('неполное окно','partial window'),
 'tui_relay_journal_gap':('есть пробел в наблюдениях','observation gap'),
 'tui_relay_journal_no_events':('событий не зафиксировано','no events recorded'),
 'tui_relay_op_started':('запуски','starts'),
 'tui_relay_op_maintenanceFailure':('сбои обслуживания','maintenance failures'),
 'tui_relay_op_authorityUncertain':('неподтверждённые полномочия','unverified authority'),
 'tui_relay_op_quotaDenied':('отказы по квоте','quota refusals'),
 'tui_relay_op_authDenied':('отказы авторизации','authorization refusals'),
 'tui_relay_op_authRateDenied':('ограничения попыток входа','authentication rate limits'),
 'tui_relay_op_requestRateDenied':('ограничения запросов','request rate limits'),
 'tui_relay_op_busy':('занятые обработчики','busy handlers'),
 'tui_relay_op_grantIssued':('новые допуски','grants issued'),
 'tui_relay_op_grantRevoked':('отозванные допуски','grants revoked'),
 'tui_relay_op_ingressConstrained':('ограничения приёма','intake restrictions'),
 'tui_relay_op_ingressRecovered':('восстановления приёма','intake recoveries'),
 'tui_relay_metrics':('Счётчики Relay на {time}','Relay counters at {time}'),
 'tui_relay_metrics_unavailable':('Текущие счётчики Relay недоступны','Current Relay counters are unavailable'),
 'tui_relay_at_limit':('Достигнут лимит','At limit'),
 'tui_relay_over_limit':('Превышен лимит','Over limit'),
 'tui_relay_metric_profiles':('допущенные профили','admitted profiles'),
 'tui_relay_metric_externalProfiles':('внешние профили','external profiles'),
 'tui_relay_metric_grantRecords':('записи допусков','grant records'),
 'tui_relay_metric_connections':('действующие сеансы','authorized sessions'),
 'tui_relay_metric_queueBytes':('байты в брокере','broker bytes'),
 'tui_relay_metric_attachmentBytes':('байты резервов вложений','reserved attachment bytes'),
 'tui_relay_capacity_reference':('Ресурсы и проверенные лимиты','Resources and verified limits'),
 'tui_relay_capacity_planning':('Ниже показаны только свежие измерения и лимиты работающего Relay. План лимитов выбирается отдельно и применяется после проверки Host.',
                                 'Only fresh measurements and limits from the running Relay appear below. A capacity plan is selected separately and applied after Host verification.'),
 'tui_relay_plan_stage':('Выбрать план лимитов из файла…','Select capacity plan from file…'),
 'tui_relay_plan_guided':('Составить план лимитов…','Build capacity plan…'),
 'tui_relay_first_guided':('Подготовить и подтвердить первый план…','Prepare and confirm initial plan…'),
 'tui_relay_first_prepare_confirm':('Проверить пустое состояние Host и сохранить точный первый запрос? При неизвестном результате повторно используйте сохранённый запрос. Доставка Relay останется закрытой до отдельного подтверждения Server.',
    'Verify empty Host state and retain one exact initial request? Reuse the retained request after an uncertain result. Relay delivery stays closed until separate Server confirmation.'),
 'tui_relay_first_prepare_failed':('Host не подтвердил пустое состояние или сохранённый запрос не соответствует текущему процессу. Действие остановлено; проверьте диагностику.',
    'Host did not confirm empty state or the retained request belongs to another runtime. Action stopped; inspect diagnostics.'),
 'tui_relay_first_review_host':('Первый запрос сохранён: {path}\nSHA-256: {digest}\nСостояние Host уже изменилось или неоднозначно. Автоматический повтор остановлен. Проверьте диагностику Host и используйте только этот же запрос после подтверждения безопасного повтора.',
    'Initial request retained: {path}\nSHA-256: {digest}\nHost state has changed or is ambiguous. Automatic retry stopped. Inspect Host diagnostics and use only this exact request after verifying that retry is safe.'),
 'tui_relay_plan_scope_unavailable':('Подтверждённая идентичность Relay недоступна. План не менялся.','Verified Relay identity is unavailable. The plan was not changed.'),
 'tui_relay_plan_guided_review':('Проверьте все значения плана для Relay {relay}.\nSHA-256 файла: {digest}\n\n{plan}\n\nПосле подтверждения план будет сохранён для следующего запуска; доставка пока закрыта.',
    'Review every value for Relay {relay}.\nFile SHA-256: {digest}\n\n{plan}\n\nConfirmation stages this plan for the next startup; delivery remains closed.'),
 'tui_relay_plan_first':('Подтвердить первый план Relay…','Confirm initial Relay plan…'),
 'tui_relay_plan_path':('Путь к сохранённому JSON-файлу плана','Path to retained plan JSON file'),
 'tui_relay_first_path':('Путь к сохранённому JSON-запросу','Path to retained request JSON file'),
 'tui_relay_plan_invalid':('Файл недоступен или его формат не прошёл проверку. План не менялся.','File is unavailable or its format failed validation. The plan was not changed.'),
 'tui_relay_plan_changed':('Файл или состояние Relay изменились до подтверждения. Откройте действие заново.','The file or Relay state changed before confirmation. Open the action again.'),
 'tui_relay_plan_confirm':('Выбрать план для Relay {relay}?\nПрофилей: {profiles}; сеансов: {sessions}; очередь: {queue} байт; вложения: {attachments} байт.\nПлан ещё не даёт доступа к Relay. Текущий экземпляр должен быть остановлен.',
                            'Select the plan for Relay {relay}?\nProfiles: {profiles}; sessions: {sessions}; queue: {queue} bytes; attachments: {attachments} bytes.\nThis does not authorize Relay. Its current instance must be stopped.'),
 'tui_relay_first_confirm':('Опубликовать первый план Relay {relay} (операция {operation})?\nИспользуется точный ранее выбранный план и сохранённый запрос. Не создавайте новый запрос при неизвестном результате: сначала проверьте состояние Host.',
                             'Publish the initial plan for Relay {relay} (operation {operation})?\nThe exact selected plan and retained request are used. Do not create a new request after an uncertain result: check Host state first.'),
 'tui_relay_plan_staged':('План сохранён для следующего запуска. Доставка Relay пока не включена.','Plan staged for the next startup. Relay delivery is still closed.'),
 'tui_relay_first_intent':('Host сохранил намерение первого плана. Дождитесь отдельного подтверждения состояния Server; доставка Relay пока не подтверждена.','Host saved the initial plan intent. Wait for separate Server-state confirmation; Relay delivery is not yet confirmed.'),
 'tui_relay_plan_unconfirmed':('Результат не подтверждён. Проверьте Host и сохранённый запрос перед повтором.','Result is unconfirmed. Check Host and the retained request before retrying.'),
 'tui_relay_plan_unavailable':('Изменение плана сейчас недоступно: требуется подтверждённое состояние службы Relay. Для выбора плана остановите службу; первый план подтверждается при работающей службе.',
                                'Plan changes are unavailable until Relay service state is confirmed. Stop the service to select a plan; confirm the initial plan while the service runs.'),
 'tui_relay_connections_unavailable':('Текущее число сеансов Relay недоступно.','Current Relay session count is unavailable.'),
 'tui_relay_disk_unavailable':('Свободное место на диске и его порог недоступны.','Free disk space and its threshold are unavailable.'),
 'tui_relay_disk_free':('Диск на {time}: {free} байт · порог {minimum} · восстановление {recovery}',
                       'Disk at {time}: {free} bytes free · threshold {minimum} · recovery {recovery}'),
 'tui_relay_disk_low':('Мало свободного места','Low free disk space'),
 'tui_relay_warnings':('Предупреждения Relay: {conditions}','Relay warnings: {conditions}'),
 'tui_relay_warning_profiles':('близко к квоте профилей','approaching a profile quota'),
 'tui_relay_warning_load':('близко к лимиту сеансов, очереди или вложений','approaching a session, queue or attachment limit'),
 'tui_relay_warning_disk':('достигнут порог свободного места','free space warning threshold reached'),
 'tui_relay_warning_broker':('подтверждён сбой брокера','broker failure confirmed'),
 'tui_relay_warning_pressure':('Relay ограничивает нагрузку','Relay is under load pressure'),
 'tui_relay_warning_settings':('Пороги предупреждений','Warning thresholds'),
 'tui_relay_warning_settings_scope':('Эти пороги действуют в TUI Manager и не меняют лимиты Relay. 0 отключает раннее предупреждение.',
                                     'These thresholds apply in Manager TUI and do not change Relay limits. 0 turns off an early warning.'),
 'tui_relay_warning_setting_profilePercent':('Профили, % квоты (0–100)','Profiles, % of quota (0–100)'),
 'tui_relay_warning_setting_loadPercent':('Сеансы, очередь и вложения, % лимита (0–100)','Sessions, queue and attachments, % of limit (0–100)'),
 'tui_relay_warning_setting_diskFreeMiB':('Свободное место, МиБ','Free disk space, MiB'),
 'tui_relay_warning_settings_invalid':('Недопустимый порог предупреждения. Изменения не сохранены.',
                                       'Invalid warning threshold. Changes were not saved.'),
 'tui_relay_warning_settings_unavailable':('Пороги недоступны или изменились. Откройте настройки заново.',
                                           'Warning thresholds are unavailable or changed. Reopen the settings.'),
 'tui_relay_warning_settings_saved':('Пороги предупреждений сохранены.','Warning thresholds saved.'),
 'tui_relay_resource_reference':('Справочные пресеты','Reference presets'),
 'tui_relay_guide':('Что делать','What to do'),
 'tui_relay_participation_none':('Участие оператора: по подтверждённым данным сейчас не требуется.',
                                  'Operator involvement: not required by the currently confirmed data.'),
 'tui_relay_participation_recommended':('Участие оператора: рекомендуется проверить состояние, если Relay нужен сейчас.',
                                         'Operator involvement: check the state if Relay is needed now.'),
 'tui_relay_participation_required':('Участие оператора: требуется для восстановления DM Relay.',
                                      'Operator involvement: required to restore DM Relay.'),
 'tui_relay_guide_view_only':('Просмотр и обновление экрана не запускают восстановление и не подтверждают доставку.',
                                'Viewing and refreshing this screen do not start recovery or confirm delivery.'),
 'tui_relay_guide_expected':('После изменения условий обновите обзор и проверьте отдельно запись хоста, службу и режим Relay.',
                               'After conditions change, refresh the overview and verify the host record, service and Relay mode separately.'),
 'tui_relay_system_unknown':('Текущие сведения не подтверждают работу Relay. Просмотр экрана не меняет состояние.',
                              'Current information does not confirm Relay operation. Viewing this screen does not change it.'),
 'tui_relay_system_quarantined':('Relay остаётся закрытым по записи хоста или подтверждённому состоянию Server. Community проверяется отдельно.',
                                  'Relay remains closed by the host record or confirmed Server state. Community is checked separately.'),
 'tui_relay_system_wiping':('Незавершённая очистка удерживает Relay закрытым. Просмотр экрана не продолжает очистку.',
                            'An incomplete wipe keeps Relay closed. Viewing this screen does not resume the wipe.'),
 'tui_relay_system_disabled':('Relay отключён после очистки. Просмотр экрана не создаёт новое поколение.',
                              'Relay is disabled after the wipe. Viewing this screen does not create a new generation.'),
 'tui_relay_system_confirmed':('Последнее наблюдение Server подтверждает режим {mode}; доставку конкретных сообщений оно не подтверждает.',
                               'The latest Server observation confirms {mode} mode; it does not confirm delivery of individual messages.'),
 'tui_relay_expected_quarantined':('До новой проверки полномочий Relay не откроется. После действий оператора обновите обзор и проверьте запись восстановления.',
                                   'Relay stays closed until authority is verified again. After operator action, refresh the overview and check the recovery record.'),
 'tui_relay_expected_running':('Проверьте приём и доставку по фактическим квитанциям устройств; режим Server сам по себе их не доказывает.',
                               'Check intake and delivery using actual device receipts; Server mode alone does not prove them.'),
 'tui_relay_diagnostics':('Техническая диагностика','Technical diagnostics'),
 'tui_relay_not_installed':('Сервер не установлен','Server is not installed'),
 'tui_relay_not_configured':('Запись DM Relay не настроена','DM Relay record is not configured'),
 'tui_relay_unavailable':('Запись недоступна','Record unavailable'),
 'tui_relay_quarantined':('Карантин включён','Quarantine is in effect'),
 'tui_relay_transition':('Переход не завершён','Transition incomplete'),
 'tui_relay_checkpoint':('Есть контрольная точка','Checkpoint recorded'),
 'tui_relay_wiping':('Очистка Relay не завершена','Relay wipe incomplete'),
 'tui_relay_disabled':('Relay отключён после очистки','Relay disabled after wipe'),
 'tui_relay_wipe':('Очистить и отключить Relay','Wipe and disable Relay'),
 'tui_relay_wipe_resume':('Продолжить очистку Relay','Resume Relay wipe'),
 'tui_relay_wipe_confirm':('Очередь, вложения и допуски поколения {generation} будут удалены из этой комнаты. Операцию нельзя отменить. Relay останется отключён, резервные копии и локальная история сохранятся.',
                           'Queue data, attachments and grants for generation {generation} will be deleted from this room. This action cannot be undone. Relay will remain disabled. Backups and local message history will be kept.'),
 'tui_relay_wipe_resume_confirm':('Продолжить ранее подтверждённую очистку поколения {generation}? Relay останется отключён.',
                                  'Resume the previously confirmed wipe for generation {generation}? Relay will remain disabled.'),
 'tui_relay_guide_not_installed':('Установка комнаты доступна в обзоре Manager.','Room setup is available in Manager Overview.'),
 'tui_relay_guide_not_configured':('Если Relay планировалось использовать, уточните его настройку у администратора хоста.','If Relay was expected, check its setup with the host administrator.'),
 'tui_relay_guide_unavailable':('Обновите обзор. Если запись по-прежнему недоступна, передайте диагностический код администратору хоста.','Refresh the overview. If the record remains unavailable, share the diagnostic code with the host administrator.'),
 'tui_relay_guide_quarantined':('Попросите администратора хоста проверить актуальность разрешений перед восстановлением Relay.','Ask the host administrator to check authorization freshness before recovering Relay.'),
 'tui_relay_guide_transition':('Обновите обзор. Если переход остаётся незавершённым, передайте диагностический код администратору хоста.','Refresh the overview. If the transition remains incomplete, share the diagnostic code with the host administrator.'),
 'tui_relay_guide_checkpoint':('Если Relay нужен сейчас, попросите администратора хоста отдельно проверить его работу.','If Relay is needed now, ask the host administrator to check it separately.'),
 'tui_relay_guide_register':('Если вам нужен Relay, зарегистрируйте его службу из обзора. После регистрации можно запустить её отдельным действием.',
                             'If you need Relay, register its service from the overview. You can then start it as a separate action.'),
 'tui_relay_guide_broker':('Проверьте журнал Server и состояние брокера Relay. После устранения сбоя обновите обзор.',
                           'Check the Server log and Relay broker. Refresh the overview after recovery.'),
 'tui_relay_guide_disk':('Проверьте свободное место на томе Relay. Освободите постороннее место или увеличьте том, сохранив данные Relay.',
                         'Check free space on the Relay volume. Free unrelated space or extend the volume while retaining Relay data.'),
 'tui_relay_guide_pressure':('Проверьте счётчики и журнал Relay. Обновите обзор после снижения нагрузки.',
                             'Check Relay counters and the journal. Refresh the overview after the load falls.'),
 'tui_relay_guide_compatibility':('Оставьте Relay в карантине. Сверьте версии Server и Manager с оператором хоста.',
                                  'Leave Relay in quarantine. Verify the Server and Manager versions with the host operator.'),
 'tui_relay_guide_storage':('Оставьте Relay в карантине. Попросите оператора хоста проверить хранилище и подтверждённую копию.',
                           'Leave Relay in quarantine. Ask the host operator to check storage and the verified backup.'),
 'tui_relay_guide_wait':('Дождитесь подтверждённого режима. Если статус не обновится, проверьте журнал Relay и диагностику.',
                        'Wait for a confirmed mode. Check the Relay journal and diagnostics if the status does not update.'),
 'tui_relay_guide_paused':('Проверьте причину паузы. Возобновите приём, когда это безопасно и команда доступна.',
                          'Check the reason for the pause. Resume intake when it is safe and the action is available.'),
 'tui_relay_guide_running':('Проверьте журнал Relay, если нужно посмотреть недавние события.',
                           'Check the Relay journal to see recent events.'),
 'tui_relay_guide_wiping':('Проверьте ход очистки. Продолжайте только ранее подтверждённую операцию.',
                          'Check wipe progress. Resume only the previously confirmed operation.'),
 'tui_relay_guide_disabled':('Relay отключён после очистки. Для нового запуска обратитесь к администратору хоста.',
                            'Relay was disabled after wiping. Contact the host administrator to start it again.'),
 'tui_relay_diagnostic_code':('Источник: локальная запись Manager\nКод состояния: {state}','Source: local Manager record\nState code: {state}'),
 'tui_relay_diagnostic_observed':('Подтверждённое наблюдение Server: {date}',
                                   'Verified Server observation: {date}'),
 'tui_relay_diagnostic_expired':('Наблюдение устарело; текущий режим Relay не подтверждён.',
                                  'Observation expired; the current Relay mode is unconfirmed.'),
 'tui_relay_diagnostic_missing':('Актуальное наблюдение Server недоступно; статус службы не доказывает доставку.',
                                  'Current Server observation is unavailable; service status does not prove delivery.'),
 'tui_relay_diagnostic_reason':('Код причины Server: {reason}', 'Server reason code: {reason}'),
 'tui_relay_progress':('Ход восстановления','Recovery progress'),
 'tui_relay_progress_unavailable':('Записи о восстановлении недоступны. Исход операций неизвестен.','Recovery records unavailable. Operation outcomes are unknown.'),
 'tui_relay_progress_current':('Текущая запись восстановления','Current recovery record'),
 'tui_relay_progress_none_current':('Текущая операция в журнале не найдена.','No current operation found in the journal.'),
 'tui_relay_progress_unknown':('Исход этой операции не подтверждён.','The outcome of this operation is unconfirmed.'),
 'tui_relay_progress_matching':('Эта операция подтверждена записью ниже.','This operation matches the confirmed record below.'),
 'tui_relay_progress_last':('Последнее подтверждённое восстановление','Last confirmed recovery'),
 'tui_relay_progress_none_last':('Запись о подтверждённом восстановлении не найдена.','No confirmed recovery record found.'),
 'tui_relay_progress_operation':('ID операции','Operation ID'),
 'tui_relay_progress_generation':('Поколение','Generation'),
 'tui_relay_progress_recorded':('Записано {date}','Recorded {date}'),
 'tui_relay_progress_selected':('Выбранная операция','Selected operation'),
 'tui_relay_progress_historical':('Восстановление подтверждено, но эта запись уже не текущая.',
                                  'Recovery is confirmed, but this record is no longer current.'),
 'tui_relay_progress_not_retained':('Выбранный ID отсутствует в доступных записях. Исход неизвестен.',
                                    'The selected ID is absent from available records. Its outcome is unknown.'),
 'tui_relay_progress_other_current':('Сейчас проверяется другая операция; выбранный ID сохранён на этом экране.',
                                     'A different operation is now current; this screen keeps the selected ID.'),
 'tui_relay_progress_refresh':('Проверить этот ID снова','Check this ID again'),
 'tui_logs':('Последние записи журнала','Recent logs'),
 'tui_doctor':('Проверить состояние','Check health'),
 'tui_start':('Запустить сервер','Start server'),
 'tui_stop':('Остановить сервер','Stop server'),
 'tui_server_update':('Проверить обновление сервера','Check for Server update'),
 'tui_manager_update':('Проверить обновление Manager','Check for Manager update'),
 'tui_backup':('Создать резервную копию','Create backup'),
 'tui_restore':('Восстановить из резервной копии','Restore from backup'),
 'tui_restore_confirm':('Восстановить {name}? Сервер вернётся к состоянию копии. Изменения после её создания исчезнут из активного сервера, текущие звонки прервутся.',
                         'Restore {name}? The server will return to the state in the backup. Later changes will disappear from the active server and active calls will disconnect.'),
 'tui_no_backups':('Резервных копий нет.','No backups available.'),
 'tui_section_keys':('↑↓ / Home End / 1–9 Выбрать   ←→ Сведения   Enter Открыть   Esc Назад','↑↓ / Home End / 1–9 Select   ←→ Details   Enter Open   Esc Back'),
 'tui_status_pages':('Сведения {page}/{pages} · ←→ другие строки','Details {page}/{pages} · ←→ other lines'),
 'tui_exit':('Выход','Exit'),
 'tui_choose':('Номер действия: ','Action number: '),
 'tui_invalid':('Выберите номер из меню.','Choose a number from the menu.'),
 'tui_return':('Enter — вернуться в меню','Enter to return to the menu'),
 'tui_empty':('Нет записей.','No entries.'),
 'tui_cancelled':('Отменено.','Cancelled.'),
 'tui_keys':('↑↓ / Home End / 1–9 Выбрать   ←→ Сведения   Enter Открыть   Esc Выход','↑↓ / Home End / 1–9 Select   ←→ Details   Enter Open   Esc Exit'),
 'tui_mouse':(' · Щелчок мышью',' · Mouse click'),
 'tui_scroll':('↑↓ / PgUp PgDn Прокрутка','↑↓ / PgUp PgDn Scroll'),
 'tui_back':('Назад','Back'),
 'tui_cancel':('Отмена','Cancel'),
 'tui_accept':('Подтвердить','Confirm'),
 'tui_resize':('Увеличьте высоту терминала','Increase the terminal height'),
 'tui_network':('Сеть','Network'),
 'tui_security':('Безопасность и история','Security and history'),
 'tui_encryption':('Сквозное шифрование обязательно. Ключи хранятся у клиентов.','End-to-end encryption is mandatory. Clients hold the encryption keys.'),
 'tui_overview':('Обзор','Overview'),
 'tui_updates':('Обновления','Updates'),
 'tui_backups':('Резервные копии','Backups'),
 'tui_diagnostics':('Диагностика','Diagnostics'),
 'tui_network_info':('Адрес и порты','Address and ports'),
 'tui_network_edit':('Изменить IP и порт','Edit IP and port'),
 'tui_encryption_title':('Сквозное шифрование','End-to-end encryption'),
 'tui_history':('Изменить лимит истории','Edit history limit'),
 'tui_install_server':('Установить обновление Server','Install Server update'),
 'tui_install_manager':('Установить обновление Manager','Install Manager update'),
 'tui_install_manifest':('Установить Server из подписанного манифеста','Install Server from a signed manifest'),
 'tui_install_zip':('Установить Server из ZIP','Install Server from ZIP'),
 'tui_auto_server':('Автообновление Server','Automatic Server updates'),
 'tui_auto_manager':('Автообновление Manager','Automatic Manager updates'),
 'tui_enabled':('Включить','Enable'),
 'tui_disabled':('Выключить','Disable'),
 'tui_on':('Включено','Enabled'),
 'tui_off':('Выключено','Disabled'),
 'tui_language':('Язык','Language'),
 'tui_initial_admin':('Приглашение первого администратора','First administrator invitation'),
 'tui_invitation_copy':('Скопируйте строку в PawTalk Client. Не передавайте её другим людям.','Copy the line into PawTalk Client. Keep it private.'),
 'tui_delete_backup':('Удалить резервную копию','Delete backup'),
 'tui_delete_confirm':('Удалить копию {name}? Она станет недоступна для восстановления.','Delete backup {name}? It will no longer be available for restore.'),
 'tui_setup':('Установить первый сервер','Set up the first server'),
 'tui_setup_confirm':('Начать установку с указанным адресом и настройками?','Install Server with the entered address and settings?'),
 'tui_published':('Опубликованный Server','Published Server'),
 'tui_local_manifest':('Подписанный манифест на диске','Signed manifest on disk'),
 'tui_local_zip':('ZIP-пакет Server на диске','Server ZIP package on disk'),
 'tui_zip_path':('Путь к ZIP-пакету Server','Path to the Server ZIP package'),
 'tui_zip_signed':('Подпись пакета проверена.','Package signature verified.'),
 'tui_zip_local':('У пакета нет подписи издателя. Подтверждайте только пакет из доверенного источника. Автообновление Server будет отключено.',
                  'The package has no publisher signature. Confirm only a package from a trusted source. Automatic Server updates will be disabled.'),
 'tui_manager_queued':('Установщик Manager запущен. После установки откройте TUI снова.','The Manager installer has been started. Reopen the TUI after it finishes.'),
 'tui_maintenance':('TUI закрыт для обслуживания Manager.','The TUI closed for Manager maintenance.'),
 'tui_admin_windows':('Откройте терминал от имени администратора.','Open the terminal as Administrator.'),
 'tui_manifest_path':('Путь к подписанному JSON-манифесту Server','Path to the signed Server JSON manifest'),
 'tui_manifest_missing':('Файл манифеста не найден.','Manifest file not found.'),
 'tui_port_hint':('Откройте TCP {base}, TCP {tcp} и UDP {udp} для клиентов. Внутренний TCP {internal} оставьте закрытым.','Allow client access to TCP {base}, TCP {tcp} and UDP {udp}. Keep internal TCP {internal} private.'),
 'tui_network_confirm':('Изменение адреса или порта прервёт текущие звонки. Старые приглашения и сохранённые адреса могут перестать работать. При смене IP сервер выпустит новый TLS-сертификат.',
                         'Changing the address or port disconnects active calls. Existing invitations and saved addresses may stop working. Changing the IP replaces the TLS certificate.'),
 'tui_history_confirm':('Изменение лимита прервёт текущие звонки. Уменьшение лимита может удалить старые сообщения.','Changing the limit disconnects active calls. Reducing it can remove older messages.'),
 'tui_server_update_confirm':('При установке Server прервутся текущие звонки.','Installing Server will disconnect active calls.'),
 'tui_stop_exit':('Остановить сервер и выйти','Stop Server and exit'),
 'tui_available':('Доступна версия {version}','Version {version} is available'),
 'tui_current':('Обновлений нет','Up to date'),
}


def text(key,lang):
    return MESSAGES[key][lang == 'en']


SETTINGS_FIELDS = {'PAWTALK_PUBLIC_IP','PAWTALK_PORT',
                   'PAWTALK_CHAT_MAX_MB','PAWTALK_SERVER_AUTO_UPDATE','PAWTALK_MANAGER_AUTO_UPDATE','PAWTALK_LANGUAGE'}


def apply_settings(controller,request):
    if not isinstance(request,dict) or set(request) != {'expected','values'}:
        raise ValueError('Invalid settings request')
    old = controller.config()
    if request['expected'] != old:
        raise ValueError('Settings changed elsewhere. Close this window and open it again.')
    values = request['values']
    if not isinstance(values,dict) or set(values) != SETTINGS_FIELDS or any(not isinstance(v,str) for v in values.values()):
        raise ValueError('Invalid settings fields')
    validate({**old,**values})
    if all(old[key] == value for key,value in values.items()):
        return False
    controller.configure(values)
    return True


def confirm(message,yes,lang):
    if yes:
        return
    if not sys.stdin.isatty():
        raise ValueError('Explicit --yes confirmation required in noninteractive mode')
    print(message)
    if input(text('confirm',lang)).strip().lower() not in ('y','yes','да'):
        raise ValueError('Cancelled')


def wizard(lang,initial=None,independent_updates=False):
    values = dict(DEFAULTS,**(initial or {}))
    values['PAWTALK_LANGUAGE'] = lang
    candidates = [] if initial else preflight.public_candidates()
    fields = [('ip','PAWTALK_PUBLIC_IP'),('port','PAWTALK_PORT'),('chat','PAWTALK_CHAT_MAX_MB'),('auto','PAWTALK_SERVER_AUTO_UPDATE')]
    if independent_updates:
        fields.append(('auto_manager','PAWTALK_MANAGER_AUTO_UPDATE'))
    values['PAWTALK_PUBLIC_IP'] = values.get('PAWTALK_PUBLIC_IP',candidates[0] if candidates else '')
    print(text('tui_encryption' if independent_updates else 'updates',lang))
    for key,field in fields:
        boolean = key in ('auto','auto_manager')
        default = 'true' if not initial and boolean else values[field]
        shown_default = (('да' if default == 'true' else 'нет') if lang == 'ru' else ('yes' if default == 'true' else 'no')) if boolean else default
        while True:
            response = input(text(key,lang)+(f' [{shown_default}]' if shown_default else '')+': ')
            # Minimal Python TTYs may return bracketed-paste delimiters literally.
            response = response.replace('\x1b[200~','').replace('\x1b[201~','').strip() or default
            if boolean:
                response = {'да':'true','yes':'true','true':'true','нет':'false','no':'false','false':'false'}.get(response.casefold())
                if response is None:
                    print(text('invalid_bool',lang))
                    continue
            else:
                try:
                    validate({**values,field:response})
                except ValueError:
                    print(text('invalid_'+key,lang))
                    continue
            values[field] = response
            if key == 'auto' and not independent_updates:
                values['PAWTALK_MANAGER_AUTO_UPDATE'] = response
            break
    return validate(values)


def manifest(file,component,keys):
    if not file:
        return release.discover(component,keys)
    with Path(file).open('rb') as stream:
        return release.verify(stream.read(16385),component,keys)


def doctor(controller,lang):
    result = dict(installed=controller.state_file.exists() and not (controller.directory/'setup.json').exists(),transactionPending=controller.journal.exists(),
                  freeMiB=shutil.disk_usage(controller.root).free//1048576,externalNetworkVerified=False)
    if not result['installed']:
        result.update(running=False,managerRunning=False)
        result['action'] = 'Manager UI: choose Server package and complete setup' if WINDOWS else 'pawtalkctl install / pawtalkctl backup restore'
        return result
    state,config = controller.state(),controller.config()
    result.update(serverVersion=state['version'],managerVersion=state['managerVersion'],image=state['image'])
    result['address'] = f'{config["PAWTALK_PUBLIC_IP"]}:{config["PAWTALK_PORT"]}'
    if WINDOWS:
        from .native import installed_desktop_version
        result['managerVersion'] = installed_desktop_version()
    for name in ['last-operation.json','last-error.json','health.json']:
        if (controller.directory/name).exists():
            result[name] = json.loads((controller.directory/name).read_text())
    try:
        info = controller.runtime.container(state,config)
        health = info['State'].get('Health',{}).get('Status','unknown')
        result['health'] = text(health if health in ('healthy','unhealthy','starting') else 'unknown',lang)
        result['running'] = bool(info['State'].get('Running'))
        result['identityOK'] = controller.runtime.identity(state,config) == state.get('identity') if health == 'healthy' else False
        result['action'] = 'pawtalkctl logs; pawtalkctl update check; pawtalkctl backup list'
    except (ValueError,RuntimeError):
        result['health'] = text('unknown',lang)
        result['action'] = 'docker info; docker compose version; systemctl status docker; pawtalkctl install'
    if WINDOWS:
        result['managerRunning'] = host('status-manager',controller.root).returncode == 0
    for name in ([] if WINDOWS else ['pawtalk-update.timer','pawtalk-health.timer']):
        if shutil.which('systemctl'):
            result[name] = subprocess.run(['systemctl','is-active','--quiet',name],capture_output=True).returncode == 0
    return result


TUI_SECTIONS = (
    ('tui_overview',(
        ('tui_refresh',()),('tui_start',('start',)),('tui_stop',('stop','--yes')),
        ('tui_initial_admin',None),('tui_setup',None),('tui_language',None),('tui_stop_exit',None),
    )),
    ('tui_network',(('tui_network_info',None),('tui_network_edit',None))),
    ('tui_security',(('tui_encryption_title',None),('tui_history',None))),
    ('tui_updates',(
        ('tui_server_update',('update','check','--details')),('tui_install_server',None),
        ('tui_install_manifest',None),('tui_auto_server',None),
        ('tui_manager_update',('manager','check','--details')),('tui_install_manager',None),('tui_auto_manager',None),
    )),
    ('tui_backups',(('tui_backup',('backup','create')),('tui_restore',None),('tui_delete_backup',None))),
    ('tui_diagnostics',(('tui_doctor',('doctor',)),('tui_logs',('logs',)))),
)
TUI_CONFIRMATIONS = {'tui_stop':'stop','tui_backup':'tui_backup_confirm'}
TUI_RELAY_STATES = frozenset(('not-installed', 'not-configured', 'unavailable',
                              'quarantined', 'transition', 'checkpoint', 'wiping', 'disabled'))
RELAY_SUPERVISOR_STATES = frozenset(('active', 'inactive', 'failed', 'activating', 'deactivating',
                                    'reloading', 'maintenance', 'refreshing'))


def terminal_output(value):
    # Logs and subprocess errors are data, including any embedded VT escapes.
    return re.sub(r'[\x00-\x08\x0b-\x1f\x7f-\x9f]', '', value.replace('\r\n','\n')).strip()


def backup_entries(directory):
    entries = []
    for path in directory.glob('backup-*'):
        metadata = path/'metadata.json'
        if not re.fullmatch(r'backup-[a-f0-9]{12}',path.name) or path.is_symlink() or metadata.is_symlink() or not metadata.is_file():
            continue
        try:
            meta = json.loads(metadata.read_text())
            created = meta['createdAt']
            if meta['schema'] == 1 and type(created) is int and 0 <= created <= 253402300799:
                entries.append(dict(name=path.name,created=created))
        except (OSError,ValueError,KeyError,TypeError):
            continue
    return sorted(entries,key=lambda entry:(entry['created'],entry['name']),reverse=True)


def tui_backups(lang,execute):
    code,output = execute('backup','list','--json')
    if code:
        return [],terminal_output(output) or text('error',lang)
    entries = json.loads(output)
    return entries,text('tui_no_backups',lang) if not entries else ''


def tui_backup_label(entry):
    date = time.strftime('%Y-%m-%d %H:%M UTC',time.gmtime(entry['created']))
    return f'{date}  {entry["name"]}'


def tui_numbered_choice(lang,items,exit_label):
    for number,label in enumerate(items,1):
        print(f'  {number}. {label}')
    print(f'  0. {exit_label}')
    choices = {str(index+1):index for index in range(len(items))}
    while (choice := input(text('tui_choose',lang)).strip()) not in choices and choice != '0':
        print(text('tui_invalid',lang))
    return choices.get(choice)


def tui_prompt(label,default=None):
    suffix = f' [{default}]' if default is not None else ''
    value = input(f'{label}{suffix}: ').replace('\x1b[200~','').replace('\x1b[201~','').strip()
    return None if value == '\x1b' else (value or default)


def tui_result(lang,code,output,command=()):
    if command[:2] in (('relay-authority', 'capacity-stage-plan'),
                       ('relay-authority', 'capacity-first-policy')):
        try:
            result = json.loads(output)
            if not code and type(result) is dict:
                if command[1] == 'capacity-stage-plan' and result.get('status') == 'staged':
                    return text('tui_relay_plan_staged', lang)
                if command[1] == 'capacity-first-policy' and result.get('status') == 'intent-published':
                    return text('tui_relay_first_intent', lang)
        except (ValueError, RecursionError):
            pass
        return text('tui_relay_plan_unconfirmed', lang)
    if not code and command in (('update','check','--details'),('manager','check','--details')):
        checked = json.loads(output)
        return text('tui_available',lang).format(version=checked['version']) if checked['available'] else text('tui_current',lang)
    if not code and command == ('relay-authority','register'):
        return text('tui_relay_registration_finished',lang)
    if command[:2] == ('relay-authority','reset-confirmed'):
        if not code:
            return text('tui_relay_reset_finished',lang)
        if output.strip() == '{"status":"conditions-changed"}':
            return text('tui_relay_action_changed',lang)
    if command[:3] == ('relay-authority','room-candidate','--checkpoint') and len(command) > 3:
        action = 'selected' if '--select-community' in command else 'prepared'
        try:
            result = json.loads(output)
            if (not code and isinstance(result, dict) and result.get('status') == action
                    and result.get('checkpointOperation') == command[3] and result.get('selected') is (action == 'selected')):
                label = 'verified' if '--verify-only' in command else action
                return text(f'tui_relay_candidate_{label}',lang).format(operation=command[3])
        except (ValueError, RecursionError):
            pass
        return text('tui_relay_candidate_unconfirmed',lang)
    if command[:2] in (('relay-authority','checkpoint-room'), ('relay-authority','publish-room-checkpoint')):
        try:
            result = json.loads(output)
            if isinstance(result, dict):
                outcome, operation = result.get('status'), result.get('checkpointOperation')
                if (isinstance(operation, str) and re.fullmatch(r'[a-f0-9]{32}', operation)
                        and ((not code and outcome == 'published') or
                             (code and outcome in ('retired', 'retirement-unconfirmed')))):
                    return text(f'tui_relay_archive_{outcome}',lang).format(operation=operation)
                if code and outcome == 'runtime-changed':
                    return text('tui_relay_action_changed',lang)
                if code and outcome == 'not-ready':
                    return text('tui_relay_archive_not-ready',lang)
        except (ValueError, RecursionError):
            pass
        return text('tui_relay_archive_unconfirmed',lang)
    if not code and command and command[0] == 'relay-authority':
        return text('tui_relay_control_finished',lang)
    return terminal_output(output) or text('error' if code else 'tui_empty',lang)


def tui_settings(lang,execute,ui,heading):
    code,output = execute('settings')
    if code:
        ui.show(heading,tui_result(lang,code,output))
        return None
    return json.loads(output)['values']


def tui_configure(ui,heading,changes):
    return ui.run(heading,('configure',*(f'{key}={value}' for key,value in changes.items()),'--yes'))


def tui_manifest_path(lang,ui,heading):
    value = ui.prompt(text('tui_manifest_path',lang))
    if value is None:
        return None
    path = Path(value).expanduser().resolve()
    if not path.is_file():
        ui.show(heading,text('tui_manifest_missing',lang))
        return None
    return str(path)


def tui_install_update(lang,execute,ui,heading,component,file=None):
    options = ('--manifest',file) if file else ()
    code,output = execute(component,'check','--details',*options)
    if code:
        ui.show(heading,tui_result(lang,code,output))
        return
    update = json.loads(output)
    if not update['available']:
        ui.show(heading,text('tui_current',lang))
        return
    details = text('tui_available',lang).format(version=update['version'])
    if file:
        details += '\n'+update['digest']
    if component == 'update':
        details += '\n\n'+text('tui_server_update_confirm',lang)
    if ui.approve(heading,details):
        # Use the exact checked manifest even if a newer release appears before confirmation.
        with tempfile.TemporaryDirectory(prefix='pawtalk-tui-') as work:
            checked = Path(work)/'manifest.json'
            atomic(checked,update['manifest'].encode())
            command = (component,'now','--manifest',str(checked))
            if WINDOWS and component == 'manager':
                code,output = execute(*command)
                if code == 0:
                    ui.plain(lambda: print(text('tui_manager_queued',lang),flush=True))
                    return 'exit'
                ui.show(heading,tui_result(lang,code,output))
            else:
                ui.run(heading,command)


def tui_windows_package(lang,execute,ui,heading,replacing=False):
    value = ui.prompt(text('tui_zip_path',lang))
    if value is None:
        return None
    raw = value.strip('"') # Paste as path in Explorer includes surrounding quotes.
    path = str(Path(raw).expanduser().resolve())
    code,output = execute('terminal-package','inspect',path)
    if code:
        ui.show(heading,tui_result(lang,code,output))
        return None
    package = json.loads(output)
    trust = text('tui_zip_signed' if package['verified'] else 'tui_zip_local',lang)
    details = f'Server {package["version"]}\n\nSHA-256: {package["sha256"]}\n\n{trust}'
    if replacing:
        details += '\n\n'+text('tui_server_update_confirm',lang)
    return package['id'] if ui.approve(heading,details) else None


def tui_update_action(key,lang,execute,ui,heading):
    if key in ('tui_install_server','tui_install_manifest'):
        if WINDOWS and key == 'tui_install_manifest':
            package = tui_windows_package(lang,execute,ui,heading,replacing=True)
            if package:
                ui.run(heading,('terminal-package','install',package))
            return None
        file = tui_manifest_path(lang,ui,heading) if key == 'tui_install_manifest' else None
        if key == 'tui_install_server' or file:
            tui_install_update(lang,execute,ui,heading,'update',file)
    elif key == 'tui_install_manager':
        return tui_install_update(lang,execute,ui,heading,'manager')
    else:
        values = tui_settings(lang,execute,ui,heading)
        if values is None:
            return
        field = 'PAWTALK_SERVER_AUTO_UPDATE' if key == 'tui_auto_server' else 'PAWTALK_MANAGER_AUTO_UPDATE'
        status = text('tui_on' if values[field] == 'true' else 'tui_off',lang)
        choice = ui.choose(heading,[text('tui_enabled',lang),text('tui_disabled',lang)],status=status)
        if choice is not None:
            tui_configure(ui,heading,{field:('true','false')[choice]})


def tui_network_inputs(lang,old_ip,old_port):
    ip = tui_prompt(text('ip',lang),old_ip)
    port = tui_prompt(text('port',lang),old_port) if ip is not None else None
    return (ip,port) if port is not None else None


def tui_label(key,lang):
    return text('tui_install_zip' if WINDOWS and key == 'tui_install_manifest' else key,lang)


def tui_extra(key,lang,execute,ui):
    heading = tui_label(key,lang)
    if key == 'tui_language':
        choice = ui.choose(heading,['Русский','English'])
        if choice is not None:
            language = ('ru','en')[choice]
            code,output = execute('status')
            if code:
                ui.show(heading,tui_result(lang,code,output))
            elif not json.loads(output)['installed']:
                execute('tui-language',language)
                return language
            elif tui_configure(ui,heading,{'PAWTALK_LANGUAGE':language}) == 0:
                return language
    elif key == 'tui_encryption_title':
        ui.show(heading,text('tui_encryption',lang))
    elif key in ('tui_network_info','tui_network_edit','tui_history'):
        values = tui_settings(lang,execute,ui,heading)
        if values is None:
            return None
        if key == 'tui_history':
            old_limit = values['PAWTALK_CHAT_MAX_MB']
            limit = ui.prompt(text('chat',lang),old_limit)
            if limit is not None and limit != old_limit and ui.approve(heading,text('tui_history_confirm',lang)):
                tui_configure(ui,heading,{'PAWTALK_CHAT_MAX_MB':limit})
        else:
            old_ip,old_port = (values[field] for field in ('PAWTALK_PUBLIC_IP','PAWTALK_PORT'))
            if key == 'tui_network_info':
                port = int(old_port)
                ui.show(heading,f'{old_ip}:{old_port}\n\n'+text('tui_port_hint',lang).format(base=port,tcp=port+1,udp=port+2,internal=port+3))
            else:
                address = ui.plain(lambda: tui_network_inputs(lang,old_ip,old_port))
                if address is not None and address != (old_ip,old_port) and ui.approve(heading,text('tui_network_confirm',lang)):
                    ip,port = address
                    tui_configure(ui,heading,{'PAWTALK_PUBLIC_IP':ip,'PAWTALK_PORT':port})
    elif key in ('tui_install_server','tui_install_manager','tui_install_manifest','tui_auto_server','tui_auto_manager'):
        return tui_update_action(key,lang,execute,ui,heading)
    elif key in ('tui_restore','tui_delete_backup'):
        entries,problem = tui_backups(lang,execute)
        if not entries:
            ui.show(heading,problem)
            return None
        choice = ui.choose(heading,[tui_backup_label(entry) for entry in entries])
        if choice is not None:
            name = entries[choice]['name']
            action,message = ('restore','tui_restore_confirm') if key == 'tui_restore' else ('delete','tui_delete_confirm')
            prompt = text(message,lang).format(name=name)
            if action == 'restore':
                prompt += '\n\n' + text('restore_freshness',lang)
            if ui.approve(heading,prompt):
                ui.run(heading,('backup',action,name,'--yes'))
    elif key == 'tui_initial_admin':
        code,output = execute('initial-admin','--url')
        if code:
            ui.show(heading,tui_result(lang,code,output))
        else:
            ui.plain(lambda: print(text('tui_invitation_copy',lang)+'\n\n'+terminal_output(output)),True)
    elif key == 'tui_setup':
        code,output = execute('status')
        if code or json.loads(output)['installed']:
            ui.show(heading,tui_result(lang,code,output) if code else text('existing',lang))
            return None
        choice = ui.choose(heading,[text('tui_published',lang),text('tui_local_zip' if WINDOWS else 'tui_local_manifest',lang)])
        if choice is not None:
            if WINDOWS:
                package = tui_windows_package(lang,execute,ui,heading) if choice else None
                if choice and package is None:
                    return None
                old = tui_settings(lang,execute,ui,heading)
                if old is None:
                    return None
                values = ui.plain(lambda: wizard(lang,old,independent_updates=True))
                if values is not None and ui.approve(heading,text('tui_setup_confirm',lang)):
                    payload = dict(source='local' if choice else 'published',id=package,expected=old,
                                   values={key:values[key] for key in SETTINGS_FIELDS})
                    ui.run(heading,('terminal-setup',payload))
                return None
            file = tui_manifest_path(lang,ui,heading) if choice else None
            if not choice or file:
                options = ('--server-manifest',file) if file else ()
                ui.plain(lambda: execute('install','--new',*options),True)
    elif key == 'tui_stop_exit' and ui.approve(heading,text('stop',lang)):
        if ui.run(heading,('stop','--yes')) == 0:
            return 'exit'
    return None


def tui_status(lang,execute):
    code,output = execute('status')
    if code:
        return terminal_output(output) or text('unknown',lang)
    status = json.loads(output)
    if not status['installed']:
        return text('tui_uninstalled',lang)
    health = status['health'] if status.get('running',True) else text('tui_stopped',lang)
    summary = text('tui_status',lang).format(server=status['serverVersion'],manager=status['managerVersion'],status=health)
    if status.get('address'):
        summary += ' · '+status['address']
    return terminal_output(summary)


def tui_relay_host_state(execute):
    return _tui_relay_host_observation(execute)[0]


def _tui_relay_host_observation(execute):
    code, output = execute('tui-relay-overview')
    if code == 0:
        try:
            result = json.loads(output)
            if isinstance(result, dict) and {'hostState'} <= result.keys() <= {'hostState', 'runtimeObservation'}:
                state = result['hostState']
                if isinstance(state, str) and state in TUI_RELAY_STATES:
                    observation = None
                    if state == 'checkpoint' and 'runtimeObservation' in result:
                        try:
                            from .relay_status import validate_runtime_projection
                            observation = validate_runtime_projection(result['runtimeObservation'], now_ms=time.time_ns() // 1_000_000)
                        except (ImportError, ValueError):
                            pass
                    return state, observation
        except (ValueError, RecursionError):
            pass
    return 'unavailable', None


def tui_relay_supervisor_snapshot(execute):
    return _tui_relay_supervisor_read(execute)[0]


def _tui_relay_supervisor_read(execute):
    if WINDOWS:
        state, observation = _tui_relay_host_observation(execute)
        return (state, 'unsupported', False, False), observation, None
    if sys.platform != 'linux':
        return ('unavailable', 'unsupported', False, False), None, None
    code, output = execute('relay-authority', 'status')
    if code == 0:
        try:
            result = json.loads(output)
            fields = {'hostState', 'supervisorState', 'startAllowed', 'mailboxReadiness'}
            if (isinstance(result, dict) and fields <= result.keys() <= fields | {'registerAllowed', 'runtimeObservation', 'wipeReview'}
                    and isinstance(result['hostState'], str) and result['hostState'] in TUI_RELAY_STATES
                    and isinstance(result['supervisorState'], str)
                    and (result['supervisorState'] in RELAY_SUPERVISOR_STATES or result['supervisorState'] == 'unregistered')
                    and type(result['startAllowed']) is bool and result['mailboxReadiness'] == 'unverified'):
                register_allowed = result.get('registerAllowed', False)
                if (type(register_allowed) is bool and
                        (not register_allowed or (result['supervisorState'] == 'unregistered' and not result['startAllowed']))):
                    observation = None
                    if 'runtimeObservation' in result and result['hostState'] == 'checkpoint' and result['supervisorState'] == 'active':
                        try:
                            from .relay_status import validate_runtime_projection
                            observation = validate_runtime_projection(result['runtimeObservation'], now_ms=time.time_ns() // 1_000_000)
                        except (ImportError, ValueError):
                            pass
                    return ((result['hostState'], result['supervisorState'], result['startAllowed'], register_allowed),
                            observation, result.get('wipeReview'))
        except (ValueError, RecursionError):
            pass
    return (tui_relay_host_state(execute), 'unavailable', False, False), None, None


def _tui_relay_metrics(observation, lang):
    observed_at = time.strftime('%H:%M:%S UTC', time.gmtime(observation['observedAtMs'] // 1000))
    values = []
    for name, metric in observation['metrics'].items():
        value, limit = metric['value'], metric.get('limit')
        label = f"{text('tui_relay_metric_' + name, lang)} {value}"
        if limit is not None:
            label += f' / {limit}'
            if name in ('profiles', 'externalProfiles', 'connections', 'queueBytes', 'attachmentBytes') and value >= limit:
                warning = text('tui_relay_over_limit' if value > limit else 'tui_relay_at_limit', lang)
                label += f' · {warning}'
        values.append(label)
    if (disk := observation.get('disk')) is not None and time.time_ns() // 1_000_000 < disk['expiresAtMs']:
        sampled_at = time.strftime('%H:%M:%S UTC', time.gmtime(disk['observedAtMs'] // 1000))
        label = text('tui_relay_disk_free', lang).format(time=sampled_at, free=disk['freeBytes'], minimum=disk['minimum'], recovery=disk['recovery'])
        if disk['freeBytes'] <= disk['minimum']:
            label += ' · ' + text('tui_relay_disk_low', lang)
        values.append(label)
    return (text('tui_relay_metrics', lang).format(time=observed_at), *values)


_TUI_RELAY_OBSERVATION_LIFETIME_MS = 5000


def _tui_relay_observation_fresh(observation):
    return (observation is not None
            and 0 <= time.time_ns() // 1_000_000 - observation['observedAtMs'] < _TUI_RELAY_OBSERVATION_LIFETIME_MS)


def _tui_relay_expiry_delay(observation):
    if not _tui_relay_observation_fresh(observation):
        return None
    now = time.time_ns() // 1_000_000
    expires = observation['observedAtMs'] + _TUI_RELAY_OBSERVATION_LIFETIME_MS
    disk = observation.get('disk')
    if disk is not None and now < disk['expiresAtMs']:
        expires = min(expires, disk['expiresAtMs'])
    return max(0, (expires - now) / 1000)


_RELAY_WARNINGS_MAX = {'profilePercent': 100, 'loadPercent': 100, 'diskFreeMiB': (2**53 - 1) // 2**20}
_RELAY_WARNINGS_DEFAULTS = dict.fromkeys(_RELAY_WARNINGS_MAX, 0)


def _relay_warning_values(values):
    if (not isinstance(values, dict) or values.keys() != _RELAY_WARNINGS_MAX.keys()
            or any(type(values[key]) is not int or not 0 <= values[key] <= maximum
                   for key, maximum in _RELAY_WARNINGS_MAX.items())):
        raise ValueError('Invalid Relay warning thresholds')
    return values


def _relay_warning_preferences(directory, values=None, expected=None):
    path = directory / 'relay-warning-settings.json'

    def read():
        record = release._read_relay_record(path, 1024, 'Relay warning settings')
        return _RELAY_WARNINGS_DEFAULTS.copy() if record is None else _relay_warning_values(record)

    if values is None:
        return read()
    _relay_warning_values(values)
    with lock(directory / 'relay-warning-settings.lock', timeout=0):
        if read() != expected:
            raise ValueError('Relay warning thresholds changed elsewhere')
        save(path, values)
    return values


def _tui_relay_warnings(observation, settings, lang):
    if not _tui_relay_observation_fresh(observation):
        return ()
    state = observation.get('state', {})
    conditions = []
    if state.get('health') == 'degraded' and state.get('reason') == 'broker':
        conditions.append('broker')
    if state.get('pressure') == 'constrained':
        conditions.append('pressure')
    values = observation['metrics']
    if settings is not None:
        for condition, field, keys in (
                ('profiles', 'profilePercent', ('profiles', 'externalProfiles')),
                ('load', 'loadPercent', ('connections', 'queueBytes', 'attachmentBytes'))):
            threshold = settings[field]
            if threshold and any((metric := values.get(key)) is not None and (limit := metric.get('limit')) is not None
                                 and metric['value'] < limit and metric['value'] * 100 >= threshold * limit for key in keys):
                conditions.append(condition)
        if ((disk := observation.get('disk')) is not None and time.time_ns() // 1_000_000 < disk['expiresAtMs']
                and disk['minimum'] < disk['freeBytes'] <= settings['diskFreeMiB'] * 2**20):
            conditions.append('disk')
    if not conditions:
        return ()
    warning = ' · '.join(text('tui_relay_warning_' + label, lang) for label in conditions)
    return (text('tui_relay_warnings', lang).format(conditions=warning),)


def _tui_relay_edit_warnings(ui, preferences, current):
    lang = ui.lang
    title = text('tui_relay_warning_settings', lang)
    if current is None:
        ui.show(title, text('tui_relay_warning_settings_unavailable', lang))
        return
    staged = {}
    for key in _RELAY_WARNINGS_MAX:
        label = text('tui_relay_warning_setting_' + key, lang)
        value = ui.prompt(label, str(current[key]))
        if value is None:
            return
        if not re.fullmatch(r'[0-9]{1,10}', value) or int(value) > _RELAY_WARNINGS_MAX[key]:
            ui.show(title, text('tui_relay_warning_settings_invalid', lang))
            return
        staged[key] = int(value)
    if staged == current:
        return
    summary = '\n'.join(f"{text('tui_relay_warning_setting_' + key, lang)}: {value}" for key, value in staged.items())
    if not ui.approve(title, summary):
        return
    try:
        preferences(staged, current)
    except (OSError, ValueError):
        ui.show(title, text('tui_relay_warning_settings_unavailable', lang))
        return
    ui.show(title, text('tui_relay_warning_settings_saved', lang))


def _tui_relay_runtime_state(observation, lang):
    state = observation.get('state') if _tui_relay_observation_fresh(observation) else None
    if state is None:
        return (text('tui_relay_live', lang),)
    observed_at = time.strftime('%H:%M:%S', time.gmtime(observation['observedAtMs'] // 1000))
    modes = text('tui_relay_modes', lang).format(
        time=observed_at,
        desired=text('tui_relay_mode_' + state['desiredMode'], lang),
        applied=text('tui_relay_mode_' + (state['appliedMode'] or 'unknown'), lang))
    condition = ' · '.join(text(f'tui_relay_{key}_{state[key]}', lang)
                           for key in ('health', 'pressure') if state[key] != 'unknown')
    return (modes, *((condition,) if condition else ()), text('tui_relay_delivery_unconfirmed', lang))


def _tui_relay_guide(state, service, actions, observation, lang):
    windows_terminal = WINDOWS and service == 'unsupported'
    if windows_terminal and state == 'quarantined':
        return text('tui_relay_reset_windows', lang)
    reason = 'windows' if windows_terminal else 'register' if 'register' in actions else state.replace('-', '_')
    if state == 'checkpoint' and (windows_terminal or service == 'active') and _tui_relay_observation_fresh(observation):
        runtime = observation.get('state', {})
        health, fault = runtime.get('health'), runtime.get('reason')
        disk = observation.get('disk')
        disk_low = bool(disk and time.time_ns() // 1_000_000 < disk['expiresAtMs'] and disk['freeBytes'] <= disk['minimum'])
        if health == 'quarantined':
            reason = {'unsupported-schema': 'compatibility', 'storage-integrity': 'storage'}.get(fault, 'quarantined')
        elif health == 'degraded' and fault == 'broker':
            reason = 'broker'
        elif disk_low or health == 'degraded' and fault == 'disk-pressure':
            reason = 'disk'
        elif health == 'degraded' and fault == 'recovering':
            reason = 'wait'
        elif runtime.get('pressure') in ('constrained', 'over-limit'):
            reason = 'pressure'
        elif health == 'healthy' and runtime.get('appliedMode') == runtime.get('desiredMode'):
            reason = {'paused-ingress': 'paused', 'running': 'running'}.get(runtime.get('appliedMode'), reason)
        elif runtime.get('appliedMode') is not None and runtime.get('desiredMode') != runtime.get('appliedMode'):
            reason = 'wait'
    return text(f'tui_relay_guide_{reason}', lang)


def _tui_relay_guide_system(state, service, observation, lang):
    # Only a fresh Server observation can establish a runtime mode. The Host
    # quarantine/wipe record remains authoritative when runtime data is stale.
    if state == 'quarantined':
        return text('tui_relay_system_quarantined', lang)
    if state == 'wiping':
        return text('tui_relay_system_wiping', lang)
    if state == 'disabled':
        return text('tui_relay_system_disabled', lang)
    if state == 'checkpoint' and (service == 'active' or WINDOWS and service == 'unsupported') and _tui_relay_observation_fresh(observation):
        runtime = observation.get('state', {})
        if runtime.get('health') == 'quarantined':
            return text('tui_relay_system_quarantined', lang)
        mode = runtime.get('appliedMode')
        if runtime.get('health') == 'healthy' and mode in ('running', 'paused-ingress') and mode == runtime.get('desiredMode'):
            return text('tui_relay_system_confirmed', lang).format(mode=text('tui_relay_mode_' + mode, lang))
    return text('tui_relay_system_unknown', lang)


def _tui_relay_guide_expected(state, service, observation, lang):
    if state == 'quarantined' or (state == 'checkpoint' and (service == 'active' or WINDOWS and service == 'unsupported')
                                  and _tui_relay_observation_fresh(observation)
                                  and observation.get('state', {}).get('health') == 'quarantined'):
        return text('tui_relay_expected_quarantined', lang)
    if state == 'checkpoint' and (service == 'active' or WINDOWS and service == 'unsupported') and _tui_relay_observation_fresh(observation):
        runtime = observation.get('state', {})
        if (runtime.get('health') == 'healthy' and runtime.get('appliedMode') == 'running'
                and runtime.get('desiredMode') == 'running'):
            return text('tui_relay_expected_running', lang)
    return text('tui_relay_guide_expected', lang)


def _tui_relay_participation(state, service, observation, lang):
    # A missing or stale observation cannot establish that the Relay is safe or
    # that an operator has no work. Keep this advisory separate from authority.
    if state in ('not-installed', 'not-configured', 'quarantined'):
        level = 'required'
    elif state == 'checkpoint' and _tui_relay_observation_fresh(observation):
        runtime = observation.get('state', {})
        if runtime.get('health') == 'quarantined':
            level = 'required'
        elif (service in ('active', 'unsupported') and runtime.get('health') == 'healthy'
              and runtime.get('appliedMode') in ('running', 'paused-ingress')
              and runtime.get('appliedMode') == runtime.get('desiredMode')
              and runtime.get('pressure') not in ('constrained', 'over-limit')):
            level = 'none'
        else:
            level = 'recommended'
    else:
        level = 'recommended'
    return text('tui_relay_participation_' + level, lang)


def _tui_relay_diagnostic_details(state, host, supervisor, observation, lang):
    rows = [text('tui_relay_diagnostic_code', lang).format(state=state), host, supervisor]
    if observation is None:
        rows.append(text('tui_relay_diagnostic_missing', lang))
    else:
        observed_at = time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(observation['observedAtMs'] // 1000))
        rows.append(text('tui_relay_diagnostic_observed', lang).format(date=observed_at))
        if _tui_relay_observation_fresh(observation):
            runtime = observation.get('state', {})
            if runtime.get('reason') is not None:
                rows.append(text('tui_relay_diagnostic_reason', lang).format(reason=runtime['reason']))
            rows.extend(_tui_relay_runtime_state(observation, lang))
        else:
            rows.append(text('tui_relay_diagnostic_expired', lang))
    return '\n'.join(rows)


def _tui_relay_operations(execute, lang):
    unavailable = text('tui_relay_journal_unavailable', lang)
    code, output = execute('relay-operations')
    if code:
        return unavailable
    try:
        report = json.loads(output)
        windows = report['windows']
        lines = [] if report['currentObservation'] == 'collected' else [unavailable]
        for window in reversed(windows):
            at = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(window['startMs'] // 1000))
            marks = [text('tui_relay_journal_' + label, lang) for field, label in (
                ('partial', 'partial'), ('gapBefore', 'gap')) if window[field]]
            counts = [f"{text('tui_relay_op_' + event, lang)} {count}" for event, count in window['counts'].items()]
            if not counts:
                counts = [text('tui_relay_journal_no_events', lang)]
            lines.extend((at + ''.join(' · ' + mark for mark in marks), '  ' + ', '.join(counts)))
        if not windows:
            lines.append(text('tui_relay_journal_empty', lang))
        return '\n'.join(lines)
    except (KeyError, OSError, TypeError, ValueError, OverflowError):
        return unavailable


def _tui_relay_grant_inventory(execute, ui):
    lang = ui.lang
    title = text('tui_relay_inventory', lang)
    try:
        from .relay_operations import decode_relay_grant_inventory
    except ImportError:
        ui.show(title, text('tui_relay_inventory_changed', lang))
        return
    cursor, observed_at, last_key = '', None, ('', '')
    while True:
        command = ('relay-grant-inventory', '--cursor=' + cursor) if cursor else ('relay-grant-inventory',)
        code, output = execute(*command)
        try:
            if code:
                raise ValueError('Relay observation unavailable')
            page = decode_relay_grant_inventory(output.strip().encode(), now_ms=time.time_ns() // 1_000_000,
                                                continuation=bool(cursor))
            if observed_at is not None and observed_at != page['observedAtMs']:
                raise ValueError('Relay observation changed')
            observed_at = page['observedAtMs']
            lines = []
            def at(value):
                return time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(value // 1000))
            for entry in page['entries']:
                key = (entry['profileId'], entry['grantId'])
                if key <= last_key:
                    raise ValueError('Repeated Relay grant')
                last_key = key
                lines.extend((entry['profileId'], text('tui_relay_inventory_entry', lang).format(
                    grant=entry['grantId'], source=text('tui_relay_inventory_source_' + str(entry['source']), lang),
                    issued=at(entry['issuedAtMs']), expires=at(entry['expiresAtMs'])), ''))
            if page.get('next') == cursor:
                raise ValueError('Repeated Relay cursor')
            header = text('tui_relay_inventory_as_of', lang).format(time=at(observed_at))
        except (OSError, ValueError, RecursionError, OverflowError):
            ui.show(title, text('tui_relay_inventory_changed', lang))
            return
        ui.show(title, '\n'.join((header, '', *(lines or [text('tui_relay_inventory_empty', lang)]))))
        cursor = page.get('next')
        if cursor is None or ui.choose(title, [text('tui_relay_inventory_next', lang)]) is None:
            return


def _tui_relay_capacity_reference(observation, lang):
    if not _tui_relay_observation_fresh(observation):
        observation = None
    details = [text('tui_relay_capacity_planning', lang)]
    if observation is not None and observation['metrics']:
        details.append('\n'.join(_tui_relay_metrics(observation, lang)))
    else:
        details.append(text('tui_relay_metrics_unavailable', lang))
    disk = observation.get('disk') if observation is not None else None
    unknown = [] if disk is not None and time.time_ns() // 1_000_000 < disk['expiresAtMs'] else [text('tui_relay_disk_unavailable', lang)]
    if observation is None or 'connections' not in observation['metrics']:
        unknown.insert(0, text('tui_relay_connections_unavailable', lang))
    if unknown:
        details.append('\n'.join(unknown))
    return '\n\n'.join(details)


def _tui_relay_plan_file(path, first=False):
    from .relay_operator_launch_plan import MAX_BYTES, _decode
    descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_CLOEXEC', 0) |
                         getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    with os.fdopen(descriptor, 'rb') as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError('Relay plan must be a regular file')
        raw = source.read(MAX_BYTES + 1)
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError('Relay plan exceeds limit')
    if not first:
        return raw, _decode(raw)
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError('Duplicate first policy field')
            value[key] = item
        return value
    request = json.loads(raw, object_pairs_hook=unique)
    from .relay_capacity_records import hex_id, validate_limits
    from .relay_capacity_operator_plan import validate_operator_plan
    if (type(request) is not dict or
            json.dumps(request, separators=(',', ':'), sort_keys=True).encode('ascii') != raw or
            request.keys() != {'runtimeId', 'relayId', 'generation', 'limits',
            'operationId', 'openOperationId', 'expectedRevision', 'commandRevision',
            'schemaVersion', 'operatorPlan'} or request['schemaVersion'] != '2' or
            not valid_checkpoint_id(request['runtimeId']) or
            type(request['expectedRevision']) is not int or request['expectedRevision'] != 0 or
            type(request['commandRevision']) is not int or request['commandRevision'] != 1):
        raise ValueError('Invalid first policy request')
    for field in ('relayId', 'generation', 'operationId', 'openOperationId'):
        hex_id(request[field])
    validate_limits(request['limits'])
    validate_operator_plan(request['operatorPlan'], request['limits'])
    return raw, request


def _tui_relay_stream_id(relay_id, generation):
    from .relay_capacity_records import hex_id
    hex_id(relay_id)
    hex_id(generation)
    scope = ('pawtalk-mailbox-stream\x00' + relay_id + '\x00' + generation).encode('ascii')
    return 'PAWTALK_MAILBOX_' + hashlib.sha256(scope).hexdigest()


def _tui_relay_first_request(selection, runtime_id, operation_id, open_operation_id):
    """Build bytes for a retained first request; never submit or save here."""
    from .relay_operator_launch_plan import _decode
    from .relay_capacity_records import canonical_bytes, hex_id
    selected = _decode(canonical_bytes(selection))
    if not valid_checkpoint_id(runtime_id):
        raise ValueError('Exact current Relay runtime is required')
    hex_id(operation_id)
    hex_id(open_operation_id)
    if operation_id == open_operation_id:
        raise ValueError('Relay transition IDs must differ')
    request = {'schemaVersion': '2', 'runtimeId': runtime_id,
        'relayId': selected['relayID'], 'generation': selected['relayGeneration'],
        'limits': selected['limits'], 'operatorPlan': selected['operatorPlan'],
        'operationId': operation_id, 'openOperationId': open_operation_id,
        'expectedRevision': 0, 'commandRevision': 1}
    raw = json.dumps(request, separators=(',', ':'), sort_keys=True).encode('ascii')
    if len(raw) > 4096:
        raise ValueError('First Relay request exceeds bounded wire')
    return raw


def _prepare_relay_first_request(controller, runtime_id):
    """Retain one exact first request before any Host policy transition."""
    from .relay_capacity_anchor import CapacityAnchorJournal
    from .relay_capacity_command_journal import CapacityCommandJournal
    from .relay_capacity_installed_identity import InstalledCapacityHostIdentity
    from .relay_capacity_store import CapacityStore, _read_file, _root
    from .relay_capacity_identity import COMMAND_VIRGIN, canonical_schema_root
    from .relay_operator_launch_plan import _read_regular, read_staged_plan
    from .relay_capacity_records import canonical_bytes
    if not valid_checkpoint_id(runtime_id):
        raise ValueError('Current Relay runtime is unavailable')
    qualified = controller.qualified_relay_scope()
    identity = InstalledCapacityHostIdentity(controller.directory)
    scope = identity.current_scope()
    if (qualified['relayId'], qualified['generation']) != (scope['relayID'], scope['relayGeneration']):
        raise ValueError('Installed Relay identity differs from verified Host scope')
    selected = read_staged_plan(controller.directory, scope['relayID'], scope['relayGeneration'])
    if selected is None:
        raise ValueError('No selected Relay operator plan')
    path = controller.directory / 'relay-capacity-first-request.json'
    with lock(controller.directory / 'operation.lock', timeout=5):
        marker = _root(canonical_schema_root(controller.directory)) / COMMAND_VIRGIN
        if len(_read_file(marker, 32)) != 32:
            raise ValueError('First Relay command witness is unavailable')
        if identity.current_scope() != scope or read_staged_plan(controller.directory,
                scope['relayID'], scope['relayGeneration']) != selected:
            raise ValueError('Relay scope or selected plan changed')
        if path.exists() or path.is_symlink():
            raw = _read_regular(path)
            try:
                request = json.loads(raw)
                expected = _tui_relay_first_request(selected, runtime_id,
                    request['operationId'], request['openOperationId'])
                if canonical_bytes(request) != raw or expected != raw:
                    raise ValueError('Retained request differs from the selected plan')
            except (KeyError, TypeError, ValueError, UnicodeError) as error:
                raise ValueError('Retained first request is invalid or belongs to another runtime or plan') from error
            store = CapacityStore.open(controller.directory,
                controller.directory.parent / 'pawtalk-relay-capacity-witness')
            commands = CapacityCommandJournal(controller.directory, identity.record['project'], identity)
            anchors = CapacityAnchorJournal(controller.directory, store.key)
            state = store._state_locked()
            safe_retry = (state['status'] == 'empty' and state['revision'] == 0 and
                not commands._records_locked() and not anchors._read_locked())
            return path, raw, safe_retry
        store = CapacityStore.open(controller.directory,
            controller.directory.parent / 'pawtalk-relay-capacity-witness')
        commands = CapacityCommandJournal(controller.directory, identity.record['project'], identity)
        anchors = CapacityAnchorJournal(controller.directory, store.key)
        state = store._state_locked()
        if (state['status'] != 'empty' or state['revision'] != 0 or
                commands._records_locked() or anchors._read_locked()):
            raise ValueError('First Relay Host state is no longer empty')
        raw = _tui_relay_first_request(selected, runtime_id,
            secrets.token_hex(32), secrets.token_hex(32))
        atomic(path, raw, 0o600)
        return path, raw, True


def _tui_relay_collect_plan(ui, relay_id, generation):
    """Collect explicit values only; return a validated canonical selection or None.

    The caller must obtain the exact scope from authenticated Host state. This
    helper neither stores a draft nor grants Relay authority.
    """
    from .relay_capacity_records import LIMIT_FIELDS, canonical_bytes, decimal, hex_id, validate_limits
    from .relay_capacity_operator_plan import (SECTIONS, FLAGS, HEX, ZERO_OK,
        broker_budget_digest, validate_operator_plan)
    from .relay_operator_launch_plan import _decode
    hex_id(relay_id)
    hex_id(generation)
    language = getattr(ui, 'lang', 'en')
    units = {'bytes': ('байт', 'bytes'), 'ms': ('мс', 'ms'),
             'count': ('количество', 'count'), 'flag': ('0/1', '0/1'),
             'digest': ('SHA-256', 'SHA-256')}
    sections = {'admission': ('Допуск', 'Admission'), 'sessions': ('Сеансы', 'Sessions'),
        'attachments': ('Вложения', 'Attachments'), 'friendRequest': ('Запросы в друзья', 'Friend requests'),
        'signalPreKeys': ('Одноразовые ключи', 'One-time keys'), 'directConsent': ('Согласие устройств', 'Device consent'),
        'rosterPublication': ('Реестр устройств', 'Device roster'), 'enrollment': ('Подключение', 'Enrollment'),
        'checkpoint': ('Резервная копия', 'Checkpoint'), 'pressure': ('Нагрузка', 'Pressure'),
        'intakeControl': ('Приём сообщений', 'Message intake'), 'grantInactivity': ('Неактивность допуска', 'Grant inactivity')}
    def unit(field):
        category = ('bytes' if 'Bytes' in field else 'ms' if field.endswith(('Ms', 'ms')) else
                    'flag' if field.endswith('Capability') or field in ('resolutions', 'retainUntilRelease', 'trackGrantActivity') else
                    'digest' if field == 'policyDigest' else 'count')
        return units[category][0 if language == 'ru' else 1]
    values = {}
    for field in sorted(LIMIT_FIELDS):
        value = ui.prompt('Relay ' + field + ' (' + unit(field) + ')')
        if value is None:
            return None
        decimal(value, positive=True)
        values[field] = value
    validate_limits(values)
    plan = {}
    for section, fields in SECTIONS.items():
        group = {}
        for field in sorted(fields):
            section_name = sections[section][0 if language == 'ru' else 1]
            value = ui.prompt(section_name + ' [' + section + '] · ' + field + ' (' + unit(field) + ')')
            if value is None:
                return None
            if (section, field) in HEX:
                hex_id(value)
            elif (section, field) in FLAGS:
                if value not in ('0', '1'):
                    raise ValueError('Invalid Relay capability choice')
            else:
                decimal(value, positive=(section, field) not in ZERO_OK)
            group[field] = value
        plan[section] = group
    device = {'streamID': _tui_relay_stream_id(relay_id, generation)}
    for field in ('maxRecords', 'maxBytes', 'payloadOverheadBytes', 'markerBytes'):
        value = ui.prompt('broker.' + field + (' (at least 512)' if field in ('payloadOverheadBytes', 'markerBytes') else ''))
        if value is None:
            return None
        decimal(value, positive=True)
        if field in ('payloadOverheadBytes', 'markerBytes') and int(value) < 512:
            raise ValueError('Broker minimum charge is 512 bytes')
        device[field] = value
    first = {field: plan['friendRequest'][field] for field in (
        'maxEnvelopeBytes', 'maxReservedBytes', 'maxReservations',
        'maxRetainedReservations', 'resolutions')}
    budgets = {'state': 'PINNED', 'device': device, 'firstContact': first}
    signed_max = 2**63 - 1
    numeric = [*values.values(), *(value for group in plan.values() for value in group.values()
                                  if value.isdecimal()),
               *(value for key, value in device.items() if key != 'streamID')]
    if any(int(value) > signed_max for value in numeric):
        raise ValueError('Relay plan exceeds Server integer range')
    queue_bytes = int(values['maxQueuedBytes']) - int(first['maxReservedBytes'])
    first_records = max(int(first['maxReservations']), int(first['maxRetainedReservations']))
    if first['resolutions'] == '1':
        first_records *= 2
    first_bytes = (int(first['maxReservedBytes']) + int(first['maxReservations']) *
                   int(device['payloadOverheadBytes']) + first_records * int(device['markerBytes']))
    if (queue_bytes <= 0 or first_records > signed_max or first_bytes > signed_max or
            int(values['maxQueuedBytes']) > int(device['maxBytes']) + first_bytes or
            int(device['maxBytes']) > int(plan['checkpoint']['maxBrokerBytes']) or
            first_bytes > int(plan['checkpoint']['maxBrokerBytes']) - int(device['maxBytes']) or
            int(first['maxEnvelopeBytes']) > 256 * 1024 or
            min(256 * 1024, queue_bytes,
                int(device['maxBytes']) - int(device['payloadOverheadBytes'])) <
            int(plan['intakeControl']['maxResponseBytes'])):
        raise ValueError('Broker allocation exceeds exact Server policy bounds')
    plan['brokerBudgetDigest'] = broker_budget_digest(budgets)
    validate_operator_plan(plan, values)
    selection = {'schemaVersion': '2', 'relayID': relay_id,
        'relayGeneration': generation, 'limits': values,
        'operatorPlan': plan, 'brokerBudgets': budgets}
    raw = canonical_bytes(selection)
    if len(raw) > 4096:
        raise ValueError('Relay operator plan exceeds staged-file limit')
    _decode(raw)
    return raw


def _tui_relay_plan_action(execute, ui, first):
    lang = ui.lang
    title = text('tui_relay_plan_first' if first else 'tui_relay_plan_stage', lang)
    path = ui.prompt(text('tui_relay_first_path' if first else 'tui_relay_plan_path', lang))
    if not path:
        return
    try:
        raw, record = _tui_relay_plan_file(path, first)
    except (OSError, ValueError, TypeError, RecursionError):
        ui.show(title, text('tui_relay_plan_invalid', lang))
        return
    if first:
        summary = text('tui_relay_first_confirm', lang).format(
            relay=record['relayId'][:12], operation=record['operationId'][:12])
    else:
        limits = record['limits']
        summary = text('tui_relay_plan_confirm', lang).format(relay=record['relayID'][:12],
            profiles=limits['maxProfiles'], sessions=limits['maxConnections'],
            queue=limits['maxQueuedBytes'], attachments=limits['maxAttachmentBytes'])
    if not ui.approve(title, summary):
        return
    try:
        current, _ = _tui_relay_plan_file(path, first)
        snapshot = tui_relay_supervisor_snapshot(execute)
        if current != raw or (snapshot[1] == 'active') == (not first):
            raise ValueError('Relay plan or supervisor changed')
    except (OSError, ValueError, TypeError, RecursionError):
        ui.show(title, text('tui_relay_plan_changed', lang))
        return
    ui.run(title, ('relay-authority', 'capacity-first-policy' if first else 'capacity-stage-plan',
                   '--request', path, '--expected-sha256', hashlib.sha256(raw).hexdigest(), '--yes'))


def _tui_relay_guided_stage(execute, ui):
    title = text('tui_relay_plan_guided', ui.lang)
    try:
        code, output = execute('relay-authority', 'capacity-scope')
        scope = json.loads(output) if code == 0 else None
        if (type(scope) is not dict or scope.keys() != {'relayId', 'generation'} or
                tui_relay_supervisor_snapshot(execute)[1] != 'inactive'):
            raise ValueError('Verified stopped Relay scope required')
        from .relay_capacity_records import hex_id
        hex_id(scope['relayId'])
        hex_id(scope['generation'])
    except (OSError, ValueError, TypeError, RecursionError):
        ui.show(title, text('tui_relay_plan_scope_unavailable', ui.lang))
        return
    try:
        raw = _tui_relay_collect_plan(ui, scope['relayId'], scope['generation'])
        if raw is None:
            return
        selected = json.loads(raw)
    except (OSError, ValueError, TypeError, RecursionError):
        ui.show(title, text('tui_relay_plan_invalid', ui.lang))
        return
    digest = hashlib.sha256(raw).hexdigest()
    summary = text('tui_relay_plan_guided_review', ui.lang).format(
        relay=scope['relayId'][:12], digest=digest,
        plan=json.dumps(selected, ensure_ascii=False, indent=2, sort_keys=True))
    if not ui.approve(title, summary):
        return
    try:
        code, output = execute('relay-authority', 'capacity-scope')
        if code != 0 or json.loads(output) != scope or tui_relay_supervisor_snapshot(execute)[1] != 'inactive':
            raise ValueError('Relay scope changed')
    except (OSError, ValueError, TypeError, RecursionError):
        ui.show(title, text('tui_relay_plan_changed', ui.lang))
        return
    with tempfile.TemporaryDirectory(prefix='pawtalk-relay-plan-') as directory:
        path = os.path.join(directory, 'plan.json')
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'wb') as target:
            target.write(raw)
            target.flush()
            os.fsync(target.fileno())
        ui.run(title, ('relay-authority', 'capacity-stage-plan', '--request', path,
                       '--expected-sha256', digest, '--yes'))


def _tui_relay_guided_first(execute, ui):
    title = text('tui_relay_first_guided', ui.lang)
    if not ui.approve(title, text('tui_relay_first_prepare_confirm', ui.lang)):
        return
    try:
        code, output = execute('relay-authority', 'capacity-prepare-first', '--yes')
        prepared = json.loads(output) if code == 0 else None
        if (type(prepared) is not dict or prepared.keys() != {'status', 'request', 'sha256', 'safeRetry'} or
                prepared['status'] != 'prepared' or not re.fullmatch(r'[a-f0-9]{64}', prepared['sha256'])):
            raise ValueError('First request not prepared')
        raw, request = _tui_relay_plan_file(prepared['request'], True)
        if hashlib.sha256(raw).hexdigest() != prepared['sha256']:
            raise ValueError('Prepared request changed')
    except (OSError, ValueError, TypeError, RecursionError, KeyError):
        ui.show(title, text('tui_relay_first_prepare_failed', ui.lang))
        return
    if prepared['safeRetry'] is not True:
        ui.show(title, text('tui_relay_first_review_host', ui.lang).format(
            path=prepared['request'], digest=prepared['sha256']))
        return
    summary = text('tui_relay_first_confirm', ui.lang).format(
        relay=request['relayId'][:12], operation=request['operationId'][:12]) + '\n\n' + \
        'SHA-256: ' + prepared['sha256'] + '\n' + json.dumps(request, ensure_ascii=False, indent=2, sort_keys=True)
    if not ui.approve(title, summary):
        return
    try:
        code, output = execute('relay-authority', 'capacity-scope')
        scope = json.loads(output) if code == 0 else None
        current, _ = _tui_relay_plan_file(prepared['request'], True)
        if (type(scope) is not dict or scope.get('relayId') != request['relayId'] or
                scope.get('generation') != request['generation'] or
                scope.get('runtimeId') != request['runtimeId'] or current != raw or
                tui_relay_supervisor_snapshot(execute)[1] != 'active'):
            raise ValueError('Prepared request or runtime changed')
    except (OSError, ValueError, TypeError, RecursionError):
        ui.show(title, text('tui_relay_plan_changed', ui.lang))
        return
    ui.run(title, ('relay-authority', 'capacity-first-policy', '--request', prepared['request'],
                   '--expected-sha256', prepared['sha256'], '--yes'))


def tui_relay_supervisor_actions(snapshot):
    host, service, start_allowed, register_allowed = snapshot
    qualified_record = host in ('checkpoint', 'transition')
    if service == 'unregistered' and qualified_record and register_allowed:
        return ('register',)
    can_start = start_allowed and qualified_record
    if service in ('inactive', 'failed') and can_start:
        return ('start',)
    if service == 'active' and can_start:
        return ('stop', 'restart')
    if service in ('active', 'activating', 'reloading', 'refreshing'):
        return ('stop',)
    return ()


def tui_relay_archive_actions(execute, snapshot):
    state, service, _, _ = snapshot
    if state != 'checkpoint' or service not in ('active', 'inactive', 'failed'):
        return {}
    code, output = execute('relay-authority', 'archive-status')
    if not code:
        try:
            result = json.loads(output)
            required = {'captureRuntime', 'retryOperation'}
            if isinstance(result, dict) and required <= result.keys() <= required | {'candidate'}:
                runtime, operation = result['captureRuntime'], result['retryOperation']
                if service == 'active' and operation is None and valid_checkpoint_id(runtime):
                    return {'checkpoint-room': ('--runtime-id', runtime, '--yes')}
                if service in ('inactive', 'failed') and runtime is None and valid_checkpoint_id(operation):
                    args = ('--checkpoint', operation)
                    actions = {'publish-room-checkpoint': (*args, '--yes')}
                    candidate = result.get('candidate')
                    if isinstance(candidate, dict) and candidate.keys() == {'phase', 'receipt'}:
                        phase, receipt = candidate['phase'], candidate['receipt']
                        valid_receipt = isinstance(receipt, str) and re.fullmatch(r'[a-f0-9]{64}', receipt)
                        if (phase == 'unprepared' and receipt is None) or (phase == 'importing' and valid_receipt):
                            actions['prepare-room-candidate'] = args
                        elif phase == 'prepared' and valid_receipt:
                            actions['verify-room-candidate'] = (*args, '--verify-only')
                            actions['select-room-candidate'] = (*args, '--select-community', '--yes', '--candidate-receipt', receipt)
                    return actions
        except (ValueError, RecursionError):
            pass
    return {}


def tui_relay_reset_action(execute, snapshot):
    state, service, _, _ = snapshot
    if WINDOWS or sys.platform != 'linux' or state not in ('quarantined', 'checkpoint') or service not in ('inactive', 'failed'):
        return None
    code, output = execute('relay-authority', 'reset-proposal')
    if not code:
        try:
            proposal = json.loads(output)
            if (isinstance(proposal, dict) and proposal.keys() == {'proposal', 'previousGeneration', 'mode'}
                    and proposal['mode'] in ('new', 'resume') and (state == 'quarantined' or proposal['mode'] == 'resume')
                    and all(isinstance(proposal[key], str) and re.fullmatch(r'[a-f0-9]{64}', proposal[key])
                            for key in ('proposal', 'previousGeneration'))):
                action = 'reset-generation' if proposal['mode'] == 'new' else 'resume-generation'
                return action, proposal['proposal'], proposal['previousGeneration']
        except (ValueError, RecursionError):
            pass
    return None


def _tui_relay_progress_snapshot(execute):
    code, output = execute('tui-relay-reset-progress')
    if code:
        return None
    try:
        result = json.loads(output)
        if (not isinstance(result,dict) or set(result) != {'available','current','lastConfirmed'}
                or result['available'] is not True):
            return None
        current, last = result['current'], result['lastConfirmed']
        for record, fields in ((current,{'id','generation'}), (last,{'id','generation','recordedAtMs'})):
            if record is not None and (not isinstance(record,dict) or set(record) != fields
                    or any(not isinstance(record[key],str) or not re.fullmatch(r'[a-f0-9]{64}',record[key])
                           for key in ('id','generation'))):
                return None
        if last is not None:
            recorded = last['recordedAtMs']
            if type(recorded) is not int or not 1 <= recorded <= 2**53 - 1:
                return None
            time.gmtime(recorded // 1000)
            if current is not None and current['id'] == last['id'] and current['generation'] != last['generation']:
                return None
    except (TypeError,ValueError,RecursionError,OverflowError,OSError):
        return None
    return current, last


def _tui_relay_progress_body(lang, snapshot, operation_id=None, retained=None, lookup_unavailable=False):
    live = text('tui_relay_live',lang)
    if snapshot is None:
        rows = ([text('tui_relay_progress_selected',lang), operation_id, ''] if operation_id else [])
        return '\n'.join([*rows,text('tui_relay_progress_unavailable',lang),'',live])
    current, last = snapshot

    def details(record):
        return [text('tui_relay_progress_operation',lang), record['id'],
                text('tui_relay_progress_generation',lang), record['generation']]
    def recorded(record):
        date = time.strftime('%Y-%m-%d %H:%M UTC',time.gmtime(record['recordedAtMs']//1000))
        return text('tui_relay_progress_recorded',lang).format(date=date)

    if operation_id is not None:
        rows = [text('tui_relay_progress_selected',lang), operation_id]
        if current is not None and current['id'] == operation_id:
            rows.extend([text('tui_relay_progress_generation',lang), current['generation']])
            if last is not None and last['id'] == operation_id:
                rows.extend([text('tui_relay_progress_matching',lang), recorded(last)])
            else:
                rows.append(text('tui_relay_progress_unknown',lang))
        elif retained is not None and retained['id'] == operation_id:
            rows.extend([text('tui_relay_progress_generation',lang), retained['generation'],
                         recorded(retained), text('tui_relay_progress_historical',lang)])
        elif last is not None and last['id'] == operation_id:
            rows.extend([text('tui_relay_progress_generation',lang), last['generation'],
                         recorded(last), text('tui_relay_progress_historical',lang)])
        elif lookup_unavailable:
            rows.append(text('tui_relay_progress_unavailable',lang))
        else:
            rows.append(text('tui_relay_progress_not_retained',lang))
        if current is not None and current['id'] != operation_id:
            rows.append(text('tui_relay_progress_other_current',lang))
        return '\n'.join([*rows,'',live])

    rows = [text('tui_relay_progress_current',lang)]
    if current is None:
        rows.append(text('tui_relay_progress_none_current',lang))
    else:
        outcome = 'matching' if last is not None and current['id'] == last['id'] else 'unknown'
        rows.extend([*details(current),text(f'tui_relay_progress_{outcome}',lang)])
    rows.extend(['',text('tui_relay_progress_last',lang)])
    if last is None:
        rows.append(text('tui_relay_progress_none_last',lang))
    else:
        rows.extend([*details(last),recorded(last)])
    return '\n'.join([*rows,'',live])


def tui_relay_reset_progress(lang,execute):
    return _tui_relay_progress_body(lang,_tui_relay_progress_snapshot(execute))


def tui_relay_progress_screen(execute,ui):
    """Keep one observed operation ID in view across later status refreshes."""
    selected_id = None
    title = text('tui_relay_progress',ui.lang)
    refresh = text('tui_relay_progress_refresh',ui.lang)
    while True:
        snapshot = _tui_relay_progress_snapshot(execute)
        if selected_id is None and snapshot is not None:
            current,last = snapshot
            record = current or last
            selected_id = record['id'] if record is not None else None
        retained = None
        lookup_unavailable = False
        if (selected_id is not None and snapshot is not None
                and all(record is None or record['id'] != selected_id for record in snapshot)):
            code, output = execute('tui-relay-reset-result', selected_id)
            if code == 0:
                try:
                    result = json.loads(output)
                    if (isinstance(result, dict) and result.keys() == {'id', 'generation', 'recordedAtMs'}
                            and result['id'] == selected_id
                            and re.fullmatch(r'[a-f0-9]{64}', result['generation'])
                            and type(result['recordedAtMs']) is int and 1 <= result['recordedAtMs'] <= 2**53 - 1):
                        retained = result
                    elif result is not None:
                        lookup_unavailable = True
                except (ValueError, TypeError, RecursionError):
                    lookup_unavailable = True
            else:
                lookup_unavailable = True
        body = _tui_relay_progress_body(ui.lang,snapshot,selected_id,retained,lookup_unavailable)
        choose_timed = getattr(ui,'choose_timed',None)
        if choose_timed is None:
            action = ui.choose(title,[refresh],status=body.splitlines())
        else:
            action = choose_timed(title,[refresh],status=body.splitlines(),interval=10)
        if action is None:
            return


def _tui_relay_intake_action(execute):
    code, output = execute('relay-intake', 'status', '--head', 'current')
    if code != 0:
        return None
    try:
        result = json.loads(output)
    except (ValueError, RecursionError):
        return None
    from .relay_status import _nonzero_hex

    if (not isinstance(result, dict) or set(result) != {'mode', 'runtimeId', 'changed', 'headToken'} or result['changed'] is not False
            or result['mode'] not in ('running', 'paused-ingress') or not valid_checkpoint_id(result['runtimeId'])
            or not _nonzero_hex(result['headToken'], 64)):
        return None
    return ('resume' if result['mode'] == 'paused-ingress' else 'pause'), result['runtimeId'], result['headToken']


def _tui_relay_wipe_action(result, state, service):
    if WINDOWS or sys.platform != 'linux' or state not in ('checkpoint', 'quarantined', 'wiping') or service not in ('inactive', 'failed'):
        return None
    if (not isinstance(result, dict) or result.keys() != {'proposal', 'mode', 'generation'}
            or result['mode'] != ('resume' if state == 'wiping' else 'new')
            or any(not isinstance(result[key], str) or not re.fullmatch(r'[a-f0-9]{64}', result[key])
                   for key in ('proposal', 'generation'))):
        return None
    return ('wipe_resume' if result['mode'] == 'resume' else 'wipe'), result['proposal'], result['generation']


def tui_relay_overview(execute, ui, warning_preferences=None):
    lang = ui.lang
    guide_label = text('tui_relay_guide',lang)
    diagnostics = text('tui_relay_diagnostics',lang)
    journal = text('tui_relay_journal',lang)
    progress = text('tui_relay_progress',lang)
    capacity = text('tui_relay_capacity_reference',lang)
    back = text('tui_back', lang)
    selected = 0
    refreshed_selection = None
    refresh = True
    thresholds = None
    while True:
        if refresh:
            if warning_preferences is not None:
                try:
                    thresholds = warning_preferences()
                except (OSError, ValueError):
                    thresholds = None
            snapshot, observation, wipe_review = _tui_relay_supervisor_read(execute)
            state, service, _, _ = snapshot
            suffix = state.replace('-', '_')
            host = text('tui_relay_host',lang).format(status=text(f'tui_relay_{suffix}',lang))
            status_key = service if service in ('active', 'inactive', 'failed', 'unregistered', 'unavailable', 'unsupported') else 'changing'
            supervisor = text('tui_relay_supervisor',lang).format(status=text(f'tui_relay_service_{status_key}',lang))
            community = text('tui_relay_community',lang).format(status=tui_status(lang,execute))
            actions = tui_relay_supervisor_actions(snapshot)
            archive_actions = tui_relay_archive_actions(execute,snapshot)
            reset = tui_relay_reset_action(execute,snapshot)
            observes_intake = (_tui_relay_observation_fresh(observation) and observation.get('state', {}).get('appliedMode')
                               in ('running', 'paused-ingress'))
            intake = (_tui_relay_intake_action(execute) if observes_intake and state == 'checkpoint'
                      and (WINDOWS or service == 'active') else None)
            wipe = _tui_relay_wipe_action(wipe_review, state, service)
        items = [text('tui_refresh',lang), guide_label]
        if WINDOWS or service != 'unsupported':
            items.append(progress)
        base_items = len(items)
        available = (*actions, *archive_actions, *((reset[0],) if reset is not None else ()),
                     *(('intake_' + intake[0],) if intake is not None else ()), *((wipe[0],) if wipe is not None else ()))
        items.extend(text(f'tui_relay_{action}',lang) for action in available)
        capacity_index = len(items)
        items.append(capacity)
        details = (community, host, supervisor, _tui_relay_participation(state, service, observation, lang))
        if state not in ('wiping', 'disabled'):
            details += _tui_relay_runtime_state(observation, lang)
            details += _tui_relay_warnings(observation, thresholds, lang)
        if not actions and intake is None and wipe is None and state != 'disabled':
            details += (text('tui_relay_control_unavailable', lang),)
        elif intake is None and state not in ('wiping', 'disabled'):
            details += (text('tui_relay_pause_unavailable', lang),)
        if _tui_relay_observation_fresh(observation):
            if observation['metrics'] or 'disk' in observation:
                details += _tui_relay_metrics(observation, lang)
            else:
                details += (text('tui_relay_metrics_unavailable', lang),)
        elif state == 'checkpoint' and (WINDOWS or service == 'active'):
            details += (text('tui_relay_metrics_unavailable', lang),)
        if refreshed_selection is not None:
            choices = [*items, back]
            selected = choices.index(refreshed_selection) if refreshed_selection in choices else 0
            refreshed_selection = None
        choose_timed = getattr(ui, 'choose_timed', None)
        if choose_timed is None:
            choice = ui.choose(text('tui_relay',lang), items, status=details, selected=selected)
        else:
            delay = _tui_relay_expiry_delay(observation)
            interval = 10 if delay is None else min(3, delay)
            choice = choose_timed(text('tui_relay',lang), items, status=details, selected=selected, interval=interval)
            if isinstance(choice, tuple):
                refreshed_selection = [*items, back][choice[0]]
                refresh = True
                continue
        if choice is None:
            return
        selected = choice
        refresh = choice == 0
        if refresh:
            continue
        if choice == 1:
            if service == 'unsupported' and not WINDOWS:
                ui.show(guide_label,text('tui_relay_guide_unsupported',lang))
                continue
            help_items = [diagnostics, journal]
            if state == 'checkpoint' and (WINDOWS or service == 'active'):
                help_items.append(text('tui_relay_inventory', lang))
            if WINDOWS or service != 'unsupported':
                help_items.append(progress)
            help_selected = 0
            while True:
                guide_status = (_tui_relay_guide(state, service, actions, observation, lang),
                                _tui_relay_participation(state, service, observation, lang),
                                _tui_relay_guide_system(state, service, observation, lang),
                                _tui_relay_guide_expected(state, service, observation, lang))
                delay = _tui_relay_expiry_delay(observation)
                if choose_timed is not None:
                    action = choose_timed(guide_label, help_items, status=guide_status, selected=help_selected,
                                          interval=10 if delay is None else min(10, delay))
                else:
                    action = ui.choose(guide_label, help_items, status=guide_status, selected=help_selected)
                if isinstance(action, tuple):
                    prior_choices = [*help_items, back]
                    previous = prior_choices[action[0]] if 0 <= action[0] < len(prior_choices) else None
                    snapshot, observation, _ = _tui_relay_supervisor_read(execute)
                    state, service, _, _ = snapshot
                    actions = tui_relay_supervisor_actions(snapshot)
                    suffix = state.replace('-', '_')
                    host = text('tui_relay_host',lang).format(status=text(f'tui_relay_{suffix}',lang))
                    status_key = service if service in ('active', 'inactive', 'failed', 'unregistered', 'unavailable', 'unsupported') else 'changing'
                    supervisor = text('tui_relay_supervisor',lang).format(status=text(f'tui_relay_service_{status_key}',lang))
                    help_items = [diagnostics, journal]
                    if state == 'checkpoint' and (WINDOWS or service == 'active'):
                        help_items.append(text('tui_relay_inventory', lang))
                    if WINDOWS or service != 'unsupported':
                        help_items.append(progress)
                    current_choices = [*help_items, back]
                    help_selected = current_choices.index(previous) if previous in current_choices else 0
                    continue
                if action is None:
                    break
                help_selected = action
                selected_item = help_items[action] if 0 <= action < len(help_items) else None
                if selected_item == progress:
                    tui_relay_progress_screen(execute, ui)
                    continue
                if selected_item == text('tui_relay_inventory', lang):
                    _tui_relay_grant_inventory(execute, ui)
                    continue
                if selected_item == journal:
                    ui.show(journal, _tui_relay_operations(execute, lang))
                    continue
                ui.show(diagnostics, _tui_relay_diagnostic_details(state, host, supervisor, observation, lang))
            refresh = True
        elif choice == capacity_index:
            if warning_preferences is None:
                _, current_observation, _ = _tui_relay_supervisor_read(execute)
                ui.show(capacity, _tui_relay_capacity_reference(current_observation, lang))
                refresh = True
                continue
            resource_snapshot = snapshot
            resource_focus = None
            while True:
                resource_state, resource_service = resource_snapshot[:2]
                resources = [text('tui_relay_resource_reference', lang), text('tui_relay_warning_settings', lang)]
                plan_action = ('stage' if resource_service == 'inactive' else
                               'first' if resource_service == 'active' else None) if not WINDOWS else None
                if plan_action is not None:
                    resources.extend((text('tui_relay_plan_guided' if plan_action == 'stage' else
                                           'tui_relay_first_guided', lang),
                                      text('tui_relay_plan_' + plan_action, lang)))
                resource_status = (text('tui_relay_warning_settings_scope', lang),
                    text('tui_relay_host', lang).format(status=text('tui_relay_' + resource_state.replace('-', '_'), lang)))
                if not WINDOWS and plan_action is None:
                    resource_status += (text('tui_relay_plan_unavailable', lang),)
                resource_selected = resources.index(resource_focus) if resource_focus in resources else 0
                if choose_timed is None:
                    action = ui.choose(capacity, resources, status=resource_status, selected=resource_selected)
                else:
                    action = choose_timed(capacity, resources, status=resource_status,
                                          selected=resource_selected, interval=10)
                if isinstance(action, tuple):
                    resource_focus = resources[action[0]] if 0 <= action[0] < len(resources) else None
                    resource_snapshot, _, _ = _tui_relay_supervisor_read(execute)
                    continue
                if action is None:
                    break
                resource_focus = resources[action]
                if action == 0:
                    resource_snapshot, current_observation, _ = _tui_relay_supervisor_read(execute)
                    ui.show(resources[0], _tui_relay_capacity_reference(current_observation, lang))
                elif action == 1:
                    _tui_relay_edit_warnings(ui, warning_preferences, thresholds)
                    try:
                        thresholds = warning_preferences()
                    except (OSError, ValueError):
                        thresholds = None
                else:
                    current_snapshot, _, _ = _tui_relay_supervisor_read(execute)
                    if current_snapshot != resource_snapshot:
                        ui.show(resource_focus, text('tui_relay_action_changed', lang))
                    elif action == 2 and plan_action == 'stage':
                        _tui_relay_guided_stage(execute, ui)
                    elif action == 2 and plan_action == 'first':
                        _tui_relay_guided_first(execute, ui)
                    elif action == 3 and plan_action is not None:
                        _tui_relay_plan_action(execute, ui, plan_action == 'first')
                    break
            refresh = True
        elif choice < base_items:
            tui_relay_progress_screen(execute,ui)
            refresh = True
        else:
            action = available[choice-base_items]
            label = items[choice]
            if wipe is not None and action == wipe[0]:
                _, proposal, generation = wipe
                if ui.approve(label, text(f'tui_relay_{action}_confirm', lang).format(generation=generation[:12])):
                    current, _, current_review = _tui_relay_supervisor_read(execute)
                    if _tui_relay_wipe_action(current_review, current[0], current[1]) == wipe:
                        ui.run(label, ('relay-authority', 'wipe-confirmed', '--proposal', proposal, '--yes'))
                    else:
                        ui.show(label, text('tui_relay_action_changed', lang))
                    selected = 0
                    refresh = True
                continue
            if intake is not None and action == 'intake_' + intake[0]:
                if ui.approve(label, text(f'tui_relay_{action}_confirm', lang)):
                    current, current_observation, _ = _tui_relay_supervisor_read(execute)
                    still_observed = (_tui_relay_observation_fresh(current_observation) and
                                      current_observation.get('state', {}).get('appliedMode') in ('running', 'paused-ingress'))
                    if (current != snapshot or not still_observed or
                            _tui_relay_intake_action(execute) != intake):
                        ui.show(label, text('tui_relay_action_changed', lang))
                    else:
                        direction, runtime, head_token = intake
                        code, _ = execute('relay-intake', direction, '--runtime', runtime, '--head', head_token)
                        message = f'tui_relay_{action}_applied' if code == 0 else 'tui_relay_intake_unconfirmed'
                        ui.show(label, text(message, lang))
                    selected = 0
                    refresh = True
                continue
            if reset is not None and action == reset[0]:
                _, proposal, generation = reset
                if ui.approve(label,text(f'tui_relay_{action}_confirm',lang).format(generation=generation)):
                    current = tui_relay_supervisor_snapshot(execute)
                    if tui_relay_reset_action(execute,current) == reset:
                        ui.run(label,('relay-authority','reset-confirmed','--proposal',proposal,'--yes'))
                    else:
                        ui.show(label,text('tui_relay_action_changed',lang))
                    selected = 0
                    refresh = True
                continue
            message = f'tui_relay_{action}_confirm' if action in ('register','stop','restart',*archive_actions) else 'tui_relay_start_confirm'
            arguments = archive_actions.get(action, ())
            prompt = text(message,lang)
            candidate_action = action.endswith('-room-candidate')
            if candidate_action or action == 'publish-room-checkpoint':
                prompt = prompt.format(operation=arguments[1])
            if ui.approve(label,prompt):
                current = tui_relay_supervisor_snapshot(execute)
                if action in archive_actions:
                    allowed = tui_relay_archive_actions(execute,current).get(action) == arguments
                else:
                    allowed = action in tui_relay_supervisor_actions(current)
                if allowed:
                    command = 'room-candidate' if candidate_action else action
                    ui.run(label,('relay-authority',command,*arguments))
                else:
                    ui.show(label,text('tui_relay_action_changed',lang))
                selected = 0
                refresh = True


def tui_navigation(execute,ui,warning_preferences=None):
    sections = TUI_SECTIONS + (('tui_relay', ()),) if WINDOWS or sys.platform == 'linux' else TUI_SECTIONS
    section = None
    root_selection = action_selection = 0
    while True:
        lang = ui.lang
        status = tui_status(lang,execute)
        if section is None:
            labels = [text(key,lang) for key,_ in sections]
            choice = ui.choose('PawTalk Manager',labels,status=status,selected=root_selection,root=True)
            if choice is None:
                return 0
            root_selection = choice
            section = sections[choice]
            if section[0] == 'tui_relay':
                tui_relay_overview(execute,ui,warning_preferences)
                section = None
                continue
            action_selection = 0
            continue
        section_key,actions = section
        labels = [tui_label(key,lang) for key,_ in actions]
        choice = ui.choose(text(section_key,lang),labels,status=status,selected=action_selection)
        if choice is None:
            section = None
            continue
        action_selection = choice
        key,command = actions[choice]
        if command is None:
            next_view = tui_extra(key,lang,execute,ui)
            if next_view == 'exit':
                return 0
            ui.lang = next_view or lang
        elif command:
            heading = text(key,lang)
            confirmation = TUI_CONFIRMATIONS.get(key)
            if not confirmation or ui.approve(heading,text(confirmation,lang)):
                ui.run(heading,command)


def tui(lang,execute,warning_preferences=None):
    def show(heading,message):
        print(f'\n{heading}\n\n{message}')
        input(f'\n{text("tui_return",ui.lang)} ')

    def approve(heading,message):
        print(f'\n{heading}')
        try:
            confirm(message,False,ui.lang)
        except ValueError:
            print(text('tui_cancelled',ui.lang))
            return False
        return True

    def run_action(heading,command):
        print(f'\n{heading}…',flush=True)
        code,output = execute(*command)
        show(heading,tui_result(ui.lang,code,output,command))
        return code

    def plain(operation,pause=False):
        result = operation()
        if pause:
            input(f'\n{text("tui_return",ui.lang)} ')
        return result

    def choose(heading,items,*,status='',selected=0,root=False):
        print(f'\n{heading}')
        if status:
            print(status if isinstance(status,str) else '\n'.join(status))
        return tui_numbered_choice(ui.lang,items,text('tui_exit' if root else 'tui_back',ui.lang))

    ui = SimpleNamespace(lang=lang,choose=choose,show=show,approve=approve,prompt=tui_prompt,run=run_action,plain=plain)
    try:
        return tui_navigation(execute,ui,warning_preferences)
    except EOFError:
        return 0
    except KeyboardInterrupt:
        print()
        return 130


def tui_line(screen,row,value,style='normal'):
    height,width = screen.dimensions()
    if 0 <= row < height and width > 2:
        screen.draw(row,1,value[:width-2],style)


class CursesConsole:
    def __init__(self,screen,curses):
        self.screen,self.curses = screen,curses
        with contextlib.suppress(curses.error):
            curses.curs_set(0)
        self.mouse = bool(curses.mousemask(curses.BUTTON1_PRESSED)[0])
        self.dimensions = screen.getmaxyx
        self.clear = screen.erase
        self.refresh = screen.refresh

    def draw(self,row,column,value,style):
        curses = self.curses
        attr = {'normal':0,'bold':curses.A_BOLD,'dim':curses.A_DIM,'selected':curses.A_REVERSE}
        # Wide log characters may reach the terminal edge before the slice ends.
        with contextlib.suppress(curses.error):
            self.screen.addstr(row,column,value,attr[style])

    def read(self, deadline=None):
        curses = self.curses
        if deadline is not None:
            milliseconds = max(0, int((deadline - time.monotonic()) * 1000))
            self.screen.timeout(milliseconds)
        try:
            key = self.screen.getch()
        finally:
            if deadline is not None:
                self.screen.timeout(-1)
        if key == -1 and deadline is not None:
            return 'timeout',-1,-1
        if key == curses.KEY_MOUSE:
            with contextlib.suppress(curses.error):
                _,x,y,_,state = curses.getmouse()
                if state & curses.BUTTON1_PRESSED:
                    return 'click',x,y
        if ord('1') <= key <= ord('9'):
            return 'digit',key-ord('1'),-1
        names = {-1:'back',9:'tab',10:'enter',13:'enter',27:'back',ord('q'):'back',
                 curses.KEY_ENTER:'enter',curses.KEY_UP:'up',curses.KEY_DOWN:'down',
                 curses.KEY_PPAGE:'page_up',curses.KEY_NPAGE:'page_down',
                 curses.KEY_HOME:'home',curses.KEY_END:'end',
                 curses.KEY_LEFT:'left',curses.KEY_RIGHT:'right'}
        return names.get(key),-1,-1

    @contextlib.contextmanager
    def suspend(self):
        self.curses.def_prog_mode()
        self.curses.endwin()
        try:
            yield
        finally:
            self.curses.reset_prog_mode()
            self.screen.clearok(True)


def tui_panel(screen,lang,heading,body,buttons=()):
    selected = offset = 0
    wrap_width = None
    while True:
        height,width = screen.dimensions()
        button_row = max(2,height-len(buttons))
        page = max(0,button_row-3)
        if width != wrap_width:
            wrap_width = width
            wrap = textwrap.TextWrapper(width=max(1,width-2),replace_whitespace=False,drop_whitespace=False)
            lines = [part for line in body.split('\n') for part in (wrap.wrap(line) or [''])]
        limit = max(0,len(lines)-page)
        offset = min(offset,limit)
        screen.clear()
        tui_line(screen,0,heading,'bold')
        for row,line in enumerate(lines[offset:offset+page],2):
            tui_line(screen,row,line)
        if limit and page:
            tui_line(screen,button_row-1,f'{text("tui_scroll",lang)}  {offset+1}–{min(offset+page,len(lines))}/{len(lines)}')
        if page:
            for index,button in enumerate(buttons):
                tui_line(screen,button_row+index,button,'selected' if index == selected else 'normal')
        elif buttons:
            tui_line(screen,height-1,text('tui_resize',lang))
        screen.refresh()
        if not buttons:
            return False
        key,x,y = screen.read()
        if key == 'back':
            return False
        if not page:
            continue
        if 0 <= y-button_row < len(buttons) and 1 <= x <= len(buttons[y-button_row]):
            return y-button_row == len(buttons)-1
        if key == 'enter':
            return selected == len(buttons)-1
        if len(buttons) > 1 and key in ('tab','up','down'):
            selected = (selected+1) % len(buttons)
        else:
            step = {'up':-1,'down':1,'page_up':-max(1,page),'page_down':max(1,page)}
            offset = max(0,min(limit,offset+step.get(key,0)))


def tui_select(screen,lang,heading,status,items,hint,selected=0,deadline=None):
    first = 0
    status_page = 0
    while True:
        height,width = screen.dimensions()
        status_lines = tuple(part for line in ((status,) if isinstance(status,str) else status)
                             for segment in line.split('\n')
                             for part in (textwrap.wrap(segment,max(1,width-2)) or ['']))
        # Keep at least a few menu actions visible on compact terminals. The
        # remaining status is reachable without changing the selected action.
        capacity = max(0,height-8)
        if len(status_lines) > capacity and capacity > 0:
            page_size = max(1,capacity-1)
            pages = (len(status_lines)+page_size-1)//page_size
            status_page = min(status_page,pages-1)
            visible_status = (*status_lines[status_page*page_size:(status_page+1)*page_size],
                text('tui_status_pages',lang).format(page=status_page+1,pages=pages))
        else:
            pages = 1
            status_page = 0
            visible_status = status_lines[:capacity]
        item_row = 3 + len(visible_status)
        visible = max(0,height-item_row-1)
        if visible:
            first = max(0,min(first,len(items)-visible))
            first = min(selected,max(first,selected-visible+1))
        screen.clear()
        tui_line(screen,0,heading,'bold')
        for row,line in enumerate(visible_status,2):
            tui_line(screen,row,line)
        for index,label in enumerate(items[first:first+visible],first):
            caption = ('› ' if index == selected else '  ')+label
            tui_line(screen,item_row+index-first,caption,'selected' if index == selected else 'normal')
        tui_line(screen,height-1,hint if visible else text('tui_resize',lang),'dim')
        screen.refresh()
        key,x,y = screen.read() if deadline is None else screen.read(deadline)
        if key == 'timeout':
            return (selected,)
        if key == 'back':
            return None
        if key == 'left':
            status_page = max(0,status_page-1)
            continue
        if key == 'right':
            status_page = min(pages-1,status_page+1)
            continue
        if key == 'home':
            selected = 0
            continue
        if key == 'end':
            selected = len(items)-1
            continue
        if key == 'digit' and x < len(items):
            selected = x
            continue
        if key in ('up','down'):
            selected = (selected+(-1 if key == 'up' else 1)) % len(items)
            continue
        if key in ('page_up','page_down'):
            selected = max(0,min(len(items)-1,selected+(-visible if key == 'page_up' else visible)))
            continue
        clicked = first+y-item_row
        if item_row <= y < item_row+visible and clicked < len(items) and 1 <= x <= 2+len(items[clicked]):
            return clicked
        if visible and key == 'enter':
            return selected


def tui_screen(screen,lang,execute,warning_preferences=None):
    def choose(heading,items,*,status='',selected=0,root=False,interval=None):
        exit_label = text('tui_exit' if root else 'tui_back',ui.lang)
        hint = text('tui_keys' if root else 'tui_section_keys',ui.lang)
        if screen.mouse:
            hint += text('tui_mouse',ui.lang)
        deadline = time.monotonic() + interval if interval is not None else None
        choice = tui_select(screen,ui.lang,heading,status,[*items,exit_label],hint,selected,deadline)
        return None if choice == len(items) else choice

    def show(heading,message):
        tui_panel(screen,ui.lang,heading,message,(text('tui_back',ui.lang),))

    def approve(heading,message):
        return tui_panel(screen,ui.lang,heading,message,(text('tui_cancel',ui.lang),text('tui_accept',ui.lang)))

    def run_action(heading,command):
        tui_panel(screen,ui.lang,heading+'…','')
        code,output = execute(*command)
        show(heading,tui_result(ui.lang,code,output,command))
        return code

    def plain(operation,pause=False):
        with screen.suspend():
            try:
                print(flush=True)
                result = operation()
                if pause:
                    input(f'\n{text("tui_return",ui.lang)} ')
                return result
            except EOFError:
                return None
            finally:
                print(flush=True)

    def prompt(label,default=None):
        return plain(lambda: tui_prompt(label,default))

    ui = SimpleNamespace(lang=lang,choose=choose,choose_timed=choose,show=show,approve=approve,prompt=prompt,run=run_action,plain=plain)
    return tui_navigation(execute,ui,warning_preferences)


def fullscreen_tui(lang,execute,warning_preferences=None):
    if WINDOWS:
        try:
            screen = WindowsConsole()
            with screen.active():
                return tui_screen(screen,lang,execute,warning_preferences)
        except TerminalMaintenance:
            print(text('tui_maintenance',lang),flush=True)
            return 0
        except OSError:
            return tui(lang,execute,warning_preferences)
        except KeyboardInterrupt:
            return 130
    try:
        import curses
    except ImportError:
        return tui(lang,execute,warning_preferences)
    try:
        curses.setupterm(fd=sys.stdout.fileno())
        if curses.tigetstr('cup'):
            curses.set_escdelay(150)
            return curses.wrapper(lambda screen: tui_screen(CursesConsole(screen,curses),lang,execute,warning_preferences))
    except curses.error:
        pass
    except KeyboardInterrupt:
        return 130
    return tui(lang,execute,warning_preferences)


def tui_main(args,lang,controller):
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise ValueError(text('tui_terminal',lang))
    if args.lang is None:
        if WINDOWS:
            from .native import manager_values
            lang = manager_values(controller,lang)['PAWTALK_LANGUAGE']
        elif controller.state_file.exists():
            lang = controller.config()['PAWTALK_LANGUAGE']
    options = ['--root',str(controller.root),'--lang',lang]
    if args.no_systemd:
        options.append('--no-systemd')

    def execute(*command):
        if command == ('relay-authority', 'status'):
            try:
                _require_relay_host_manager(controller)
                _require_relay_systemd(args)
                return 0,json.dumps(_relay_authority_status(controller))
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                return 1,''
        if command == ('tui-relay-overview',):
            if WINDOWS:
                view = _windows_relay_runtime_overview(controller)
                return 0,json.dumps({key: value for key, value in view.items() if key != 'recovery'})
            if sys.platform == 'linux':
                return 0,json.dumps(read_relay_overview(controller.directory))
        if command == ('tui-relay-reset-progress',):
            if WINDOWS:
                return 0,json.dumps(read_windows_relay_overview(controller.directory)['recovery'])
            if sys.platform == 'linux':
                return 0,json.dumps(read_relay_reset_progress(controller.directory))
        if len(command) == 2 and command[0] == 'tui-relay-reset-result':
            try:
                record = read_relay_reset_result_by_id(controller.directory, command[1])
                return 0,json.dumps(None if record is None else {'id': record['operationId'],
                    'generation': record['generation'], 'recordedAtMs': record['recordedAtMs']})
            except (ValueError, OSError):
                return 1,''
        if command[0] == 'tui-language':
            options[3] = command[1]
            return 0,''
        if WINDOWS and command[0] in ('settings','configure','terminal-package','terminal-setup','backup'):
            result = windows_tui_operation(controller,options[3],command)
            if result is not None:
                code,output = result
                if code == 0 and command[0] == 'configure':
                    for value in command[1:]:
                        if value.startswith('PAWTALK_LANGUAGE='):
                            options[3] = value.partition('=')[2]
                return code,output
        script = Path(__file__).resolve().parent.parent/'pawtalkctl'
        entry = [sys.executable,'-B','-X','utf8','-I',str(script),*options,*command]
        if command[0] == 'install':
            return subprocess.run(entry).returncode,''
        if command[:2] == ('backup','restore'):
            # Fresh-host restore may hand off to another verified Manager via exec.
            result = subprocess.run(entry,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,encoding='utf-8',errors='replace')
            return result.returncode,result.stdout
        output = io.StringIO()
        if command[:2] in (('relay-authority', 'capacity-stage-plan'),
                           ('relay-authority', 'capacity-first-policy')):
            try:
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    code = main([*options,*command])
            except (OSError, ValueError):
                return 1, ''
        else:
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                code = main([*options,*command])
        if code == 0 and command[0] == 'configure':
            for value in command[1:]:
                if value.startswith('PAWTALK_LANGUAGE='):
                    options[3] = value.partition('=')[2]
        return code,output.getvalue()

    def warning_preferences(values=None, expected=None):
        return _relay_warning_preferences(controller.directory, values, expected)

    return fullscreen_tui(lang,execute,warning_preferences)


def windows_tui_operation(controller,lang,command):
    from .native import manager_values
    import zipfile

    action = command[0]
    if action == 'backup' and (command[1] != 'restore' or not controller.state_file.exists()):
        return None
    try:
        if action == 'settings':
            return 0,json.dumps(dict(values=manager_values(controller,lang)))
        with lock(controller.directory/'operation.lock',timeout=10):
            pending = (controller.directory/'setup.json').exists()
            if not pending:
                controller.recover()
            if action == 'terminal-setup':
                desktop_execute(controller,'setup-server',command[1])
                return 0,text('installed',lang)
            if command[:2] == ('terminal-package','inspect'):
                return 0,json.dumps(desktop_execute(controller,'inspect-server-package',dict(path=command[2])))
            if not controller.state_file.exists() or pending:
                raise ValueError('No installed room')
            if action == 'configure':
                old = controller.config()
                changes = dict(value.split('=',1) for value in command[1:] if value != '--yes')
                if not changes.keys() <= SETTINGS_FIELDS:
                    raise ValueError('Invalid settings fields')
                values = {key:changes.get(key,old[key]) for key in SETTINGS_FIELDS}
                apply_settings(controller,dict(expected=old,values=values))
                publish_desktop_status(controller)
            elif action == 'terminal-package':
                desktop_execute(controller,'install-server-package',dict(id=command[2]))
            else:
                name = command[2]
                meta,_ = controller.snapshot(name)
                state = meta['state']
                if state.get('localPackage'):
                    if state['localPackage'] != state['windows']['sha256']:
                        raise ValueError('Backup local Server artifact differs from the package receipt')
                else:
                    keys = json.loads((controller.etc/'trust.json').read_text())
                    release.verify_snapshot(meta,keys)
                desktop_execute(controller,'backup-restore',dict(name=name))
            return 0,text('changed',lang)
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError,zipfile.BadZipFile) as error:
        return 1,text('error',lang)+' '+str(error)


_RELAY_SUPERVISOR_SERVICE = 'pawtalk-relay-authority.service'
_RELAY_SUPERVISOR_RUNTIME = Path('/run/pawtalk-relay-authority')
_RELAY_SUPERVISOR_LEGACY_UNIT = b"""[Unit]
Description=PawTalk Relay authority supervisor
After=docker.service
Requires=docker.service

[Service]
Type=exec
ExecStart=/opt/pawtalk-manager/launcher relay-authority supervise
RuntimeDirectory=pawtalk-relay-authority
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
UMask=0077
Restart=no
TimeoutStopSec=15s
"""
RELAY_SUPERVISOR_UNIT = _RELAY_SUPERVISOR_LEGACY_UNIT.replace(
    b'Type=exec\n', b'Type=notify\nNotifyAccess=main\nTimeoutStartSec=90s\n',
)


def _relay_supervisor_unit_path(controller):
    return controller.root/'etc/systemd/system'/_RELAY_SUPERVISOR_SERVICE


def _registered_relay_unit(controller, *, required=True):
    unit = _relay_supervisor_unit_path(controller)
    try:
        status = unit.lstat()
    except FileNotFoundError:
        if required:
            raise ValueError('Relay supervisor is not registered') from None
        return None
    accepted = (RELAY_SUPERVISOR_UNIT, _RELAY_SUPERVISOR_LEGACY_UNIT)
    if (not stat.S_ISREG(status.st_mode) or status.st_uid != 0
            or stat.S_IMODE(status.st_mode) != 0o644 or status.st_size not in map(len, accepted)):
        raise ValueError('Unexpected Relay supervisor unit')
    content = unit.read_bytes()
    if content not in accepted:
        raise ValueError('Unexpected Relay supervisor unit')
    return unit, content


def _relay_supervisor_state():
    state = run(['systemctl', 'show', '--property=ActiveState', '--value', _RELAY_SUPERVISOR_SERVICE],
                timeout=5).decode('ascii').strip()
    if state not in RELAY_SUPERVISOR_STATES:
        raise ValueError('Unexpected Relay supervisor state')
    return state


def _relay_supervisor_main_pid():
    value = run(['systemctl', 'show', '--property=MainPID', '--value', _RELAY_SUPERVISOR_SERVICE],
                timeout=5).decode('ascii').strip()
    if not re.fullmatch(r'[1-9][0-9]{0,9}', value) or not 1 < int(value) < 2**31:
        raise ValueError('Relay supervisor process is not available')
    return int(value)


def _relay_stopped_supervisor(controller):
    _, unit = _registered_relay_unit(controller)
    fields = ('LoadState', 'ActiveState', 'MainPID', 'ControlPID', 'InvocationID', 'StateChangeTimestampMonotonic')
    raw = run(['systemctl', 'show', *(f'--property={key}' for key in fields), _RELAY_SUPERVISOR_SERVICE], timeout=5)
    if len(raw) > 1024:
        raise ValueError('Unable to verify the stopped Relay supervisor')
    state = {}
    for line in raw.decode('ascii').splitlines():
        key, separator, value = line.partition('=')
        if not separator or key in state:
            raise ValueError('Unable to verify the stopped Relay supervisor')
        state[key] = value
    if (state.keys() != set(fields) or state['LoadState'] != 'loaded' or state['ActiveState'] not in ('inactive', 'failed')
            or state['MainPID'] != '0' or state['ControlPID'] != '0'
            or not re.fullmatch(r'(?:[a-f0-9]{32})?', state['InvocationID'])
            or not re.fullmatch(r'(?:0|[1-9][0-9]{0,19})', state['StateChangeTimestampMonotonic'])):
        raise ValueError('Stop the qualified Relay supervisor before confirming generation reset')
    return {'unit': hashlib.sha256(unit).hexdigest(), **state}


def _ensure_relay_notify_unit(controller, registered, *, closed_launch=False):
    # Callers hold the registration lock. Recovery and reset are fenced until
    # the unit is published. Releasing the operation lock before touching
    # systemd lets a starting supervisor acquire it for its own checks.
    with controller.qualified_relay_service(closed_launch=closed_launch):
        if registered is None:
            atomic(_relay_supervisor_unit_path(controller), RELAY_SUPERVISOR_UNIT, 0o644)
        elif registered[1] == _RELAY_SUPERVISOR_LEGACY_UNIT:
            if _relay_supervisor_state() not in ('inactive', 'failed'):
                raise ValueError('Stop the running Relay supervisor before upgrading its service')
            atomic(registered[0], RELAY_SUPERVISOR_UNIT, 0o644)
    run(['systemctl', 'daemon-reload'])


def _relay_supervisor_notify_address():
    address = os.environ.get('NOTIFY_SOCKET', '')
    if address.startswith('@'):
        address = '\0' + address[1:]
    elif not address.startswith('/'):
        raise ValueError('Relay supervisor requires the systemd notification socket')
    return address


def _notify_relay_supervisor_ready(address):
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notification:
        notification.settimeout(5)
        notification.sendto(b'READY=1', address)


def _require_relay_host_manager(controller):
    if sys.platform != 'linux' or WINDOWS or not admin() or controller.root != Path('/'):
        raise ValueError('Relay authority requires the local Linux host Manager')


def _require_relay_systemd(args):
    if args.no_systemd or not Path('/run/systemd/system').is_dir():
        raise ValueError('Relay supervision requires systemd')


def _relay_authority_status(controller):
    registered = _registered_relay_unit(controller, required=False)
    supervisor = _relay_supervisor_state() if registered else 'unregistered'
    start_allowed = False
    register_allowed = False
    if bundles.has_linux_relay_modules() and (
            registered is None or registered[1] == RELAY_SUPERVISOR_UNIT or supervisor in ('inactive', 'failed')):
        try:
            controller.registered_relay_id(closed_launch=registered is not None)
        except (OSError, ValueError):
            pass
        else:
            register_allowed = registered is None
            start_allowed = registered is not None
    result = {
        **read_relay_overview(controller.directory),
        'supervisorState': supervisor,
        'startAllowed': start_allowed,
        'registerAllowed': register_allowed,
        'mailboxReadiness': 'unverified',
    }
    if (registered is not None and supervisor in ('inactive', 'failed') and result['hostState'] in ('checkpoint', 'quarantined', 'wiping')
            and bundles.has_linux_relay_modules()):
        try:
            from .relay_checkpoint_storage import preview_linux_wipe
            result['wipeReview'] = preview_linux_wipe(controller, lambda: _relay_stopped_supervisor(controller))
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            pass
    if (bundles.has_linux_relay_modules() and registered is not None and supervisor == 'active' and
            result['hostState'] == 'checkpoint'):
        try:
            from .relay_checkpoint_operator import observe_relay_runtime_status
            pid = _relay_supervisor_main_pid()
            observation = observe_relay_runtime_status(_RELAY_SUPERVISOR_RUNTIME, pid)
            if (observation is not None and _relay_supervisor_main_pid() == pid and
                    read_relay_overview(controller.directory)['hostState'] == 'checkpoint'):
                result['runtimeObservation'] = observation
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            pass
    return result


def relay_operations_report(controller):
    try:
        from .relay_operations import read_relay_operations
    except ImportError:
        raise ValueError('This Manager bundle does not provide Relay diagnostics') from None

    collected = False
    if WINDOWS:
        collected = _windows_relay_runtime_overview(controller, operations=True).get('operationsCollected') is True
    else:
        _require_relay_host_manager(controller)
        try:
            if _registered_relay_unit(controller, required=False) and _relay_supervisor_state() == 'active':
                from .relay_checkpoint_operator import collect_relay_runtime_operations
                collected = collect_relay_runtime_operations(_RELAY_SUPERVISOR_RUNTIME, _relay_supervisor_main_pid())
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            pass
    windows = read_relay_operations(controller.directory, now_ms=time.time_ns() // 1_000_000)
    return {'currentObservation': 'collected' if collected else 'unavailable', 'windows': windows}


def relay_operations_command(controller):
    print(json.dumps(relay_operations_report(controller)))
    return 0


def relay_grant_inventory_command(controller, cursor):
    try:
        from .relay_operations import valid_grant_inventory_cursor
    except ImportError:
        raise ValueError('This Manager bundle does not provide Relay grant inventory') from None

    if cursor and not valid_grant_inventory_cursor(cursor):
        raise ValueError('Invalid Relay grant inventory cursor')
    if WINDOWS:
        page = _windows_relay_runtime_overview(controller, inventory_cursor=cursor).get('grantInventory')
    else:
        _require_relay_host_manager(controller)
        if not _registered_relay_unit(controller, required=False) or _relay_supervisor_state() != 'active':
            raise ValueError('The local Relay supervisor is unavailable')
        from .relay_checkpoint_operator import observe_relay_grant_inventory

        pid = _relay_supervisor_main_pid()
        page = observe_relay_grant_inventory(_RELAY_SUPERVISOR_RUNTIME, pid, cursor)
        if _relay_supervisor_main_pid() != pid or read_relay_overview(controller.directory)['hostState'] != 'checkpoint':
            page = None
    if page is None:
        raise ValueError('Relay grant inventory is unavailable. Restart from the first page.')
    print(json.dumps(page, separators=(',', ':')))
    return 0


def _windows_relay_intake(controller, action, expected_runtime=None, expected_head_token=None, *, timeout=4):
    from .relay_status import control_windows_relay_intake

    def call(verb, *, input=None):
        response = host(verb, controller.root, input=input, timeout=timeout)
        if response.returncode != 0 or not 0 < len(response.stdout) <= 4097:
            raise ValueError('Relay intake change was not confirmed. Read its current state before retrying.')
        return response.stdout

    return control_windows_relay_intake(controller, action, call, expected_runtime, expected_head_token)


def relay_intake_command(controller, action, expected_runtime=None, head_token=None):
    from .relay_status import relay_intake_head_token, valid_relay_intake_request

    if expected_runtime is not None and not valid_checkpoint_id(expected_runtime):
        raise ValueError('Invalid Relay runtime identity')
    observe_head = action == 'status' and head_token == 'current'
    if not valid_relay_intake_request(action, head_token) or (head_token is not None and not observe_head and expected_runtime is None):
        raise ValueError('Invalid Relay intake authority observation')
    if WINDOWS:
        if observe_head:
            from .controller import read_windows_relay_control_scope

            scope = read_windows_relay_control_scope(controller.directory)
            if scope is None:
                raise ValueError('The local Relay supervisor is unavailable')
            head_token = relay_intake_head_token(scope['head'])
        result = _windows_relay_intake(controller, action, expected_runtime, head_token)
        if observe_head:
            result = result | {'headToken': head_token}
        print(json.dumps(result, separators=(',', ':')))
        return 0
    _require_relay_host_manager(controller)
    from .relay_checkpoint_operator import observe_relay_checkpoint_operator, request_relay_intake

    # The Server needs operation.lock for the protected Host transition.
    # The supervisor checks the exact head on each side of the socket call.
    if not _registered_relay_unit(controller, required=False) or _relay_supervisor_state() != 'active':
        raise ValueError('The local Relay supervisor is unavailable')
    pid = _relay_supervisor_main_pid()
    runtime_id = observe_relay_checkpoint_operator(_RELAY_SUPERVISOR_RUNTIME, pid)
    if expected_runtime is not None and expected_runtime != runtime_id:
        raise ValueError('The Relay runtime changed. Read its current state before retrying.')
    result = request_relay_intake(_RELAY_SUPERVISOR_RUNTIME, pid, runtime_id, action, head_token)
    if _relay_supervisor_main_pid() != pid:
        raise ValueError('Relay intake change was not confirmed. Read its current state before retrying.')
    print(json.dumps(result | {'runtimeId': runtime_id}, separators=(',', ':')))
    return 0


def relay_operator_command(controller, args):
    import secrets
    from .relay_status import RELAY_OPERATOR_SCOPES, control_windows_relay_operator, require_relay_operator_intent

    if args.action == 'show':
        if args.scope or args.binding is not None or args.expected_revision is not None:
            raise ValueError('Reading a Relay operator does not accept an assignment')
    elif (args.runtime is None or args.binding is None or args.expected_revision is None
          or (args.action == 'revoke' and args.scope) or (args.action == 'set' and not args.scope)):
        raise ValueError('Use the exact binding, assignment revision and runtime from relay-operator show')
    if len(set(args.scope)) != len(args.scope) or any(scope not in RELAY_OPERATOR_SCOPES for scope in args.scope):
        raise ValueError('Choose distinct Relay scopes: ' + ', '.join(RELAY_OPERATOR_SCOPES))
    mask = sum(1 << RELAY_OPERATOR_SCOPES.index(scope) for scope in args.scope)
    intent = dict(action=args.action, deviceId=args.device, binding=args.binding or '',
                  expectedRevision=args.expected_revision if args.expected_revision is not None else 0,
                  runtimeId=args.runtime, scopes=mask, operation=secrets.token_hex(32))
    if WINDOWS:
        def call(verb, *, input=None):
            response = host(verb, controller.root, input=input,
                            timeout=12 if verb == 'relay-operator-native' and args.action != 'show' else 4)
            if response.returncode != 0 or not 0 < len(response.stdout) <= 4097:
                raise ValueError('Relay operator assignment was not confirmed. Read its current state before retrying.')
            return response.stdout

        result = control_windows_relay_operator(controller, intent, call)
    else:
        _require_relay_host_manager(controller)
        from .relay_checkpoint_operator import observe_relay_checkpoint_operator, request_relay_operator

        # The supervised Server acquires operation.lock during the Host
        # transition. Each peer revalidates the protected scope around IPC.
        if not _registered_relay_unit(controller, required=False) or _relay_supervisor_state() != 'active':
            raise ValueError('The local Relay supervisor is unavailable')
        pid = _relay_supervisor_main_pid()
        runtime = observe_relay_checkpoint_operator(_RELAY_SUPERVISOR_RUNTIME, pid)
        if intent['runtimeId'] is not None and intent['runtimeId'] != runtime:
            raise ValueError('The Relay runtime changed. Read the operator assignment before retrying.')
        intent['runtimeId'] = runtime
        require_relay_operator_intent(intent)
        result = request_relay_operator(_RELAY_SUPERVISOR_RUNTIME, pid, intent)
        if _relay_supervisor_main_pid() != pid:
            raise ValueError('Relay operator assignment was not confirmed. Read its current state before retrying.')
    print(json.dumps(result, separators=(',', ':')))
    return 0


def relay_authority_command(controller, args):
    """Dispatch one explicit operation against the installed local Manager."""
    if WINDOWS and args.action == 'activate-deny-policy':
        if not admin() or not args.yes:
            raise ValueError('Relay deny policy activation requires the local Windows administrator')
        print(json.dumps(controller.establish_relay_deny_policy(), separators=(',', ':')))
        return 0
    if WINDOWS and args.action == 'provision':
        if not admin():
            raise ValueError('Relay provisioning requires the local Windows host Manager')
        controller.provision_relay_authority(args.relay_id, args.generation)
        return 0
    _require_relay_host_manager(controller)
    if not bundles.has_linux_relay_modules():
        if args.action == 'archive-status':
            print(json.dumps({'captureRuntime': None, 'retryOperation': None}))
            return 0
        if args.action not in ('status', 'stop'):
            raise ValueError('DM Relay operations require a Manager package with Linux Relay support')
    if args.action == 'provision':
        controller.provision_relay_authority(args.relay_id, args.generation)
        return 0
    if args.action in ('community-disclosure-key', 'community-disclosure-arm',
                       'community-disclosure-migrate', 'community-disclosure-bundle'):
        _require_relay_systemd(args)
        if args.action != 'community-disclosure-bundle' and not args.yes:
            raise ValueError('Community disclosure Host activation requires explicit confirmation')
        from .relay_community_disclosure_attestation import provision_host_key, read_host_key_identity
        from .relay_community_disclosure_authority import (
            ACTIVATED, CommunityDisclosureAuthority, read_community_disclosure_launch_plan)
        with lock(controller.directory/'relay-registration.lock', timeout=5):
            stopped = _relay_stopped_supervisor(controller)
            relay_scope = controller.qualified_relay_scope()
            installation = release.read_relay_installation(controller.directory)
            if installation is None:
                raise ValueError('Community disclosure needs the registered Relay installation')
            if args.action == 'community-disclosure-key':
                try:
                    identity = read_host_key_identity(controller.directory)
                except FileNotFoundError:
                    try:
                        (controller.directory / ACTIVATED).lstat()
                    except FileNotFoundError:
                        pass
                    else:
                        raise ValueError('A missing activated Host issuer needs verified recovery') from None
                    identity = provision_host_key(controller.directory)
                result = {'status': 'provisioned', 'project': installation['project'],
                          'relayId': relay_scope['relayId'], 'generationId': relay_scope['generation'], **identity}
            elif args.action in ('community-disclosure-arm', 'community-disclosure-migrate'):
                identity = read_host_key_identity(controller.directory)
                authority = CommunityDisclosureAuthority(controller.directory, installation['project'],
                    args.server_id, args.cutover_digest, relay_scope['relayId'], relay_scope['generation'])
                operation = secrets.token_hex(32)
                if args.action == 'community-disclosure-arm':
                    authority.arm_initialization(operation)
                else:
                    authority.arm_migration(operation)
                result = {'status': 'armed' if args.action == 'community-disclosure-arm' else 'migration-armed',
                          'scope': authority.scope, 'operationId': operation,
                          'issuerKeyId': identity['issuerKeyId']}
            else:
                identity = read_host_key_identity(controller.directory)
                binding = {'project': installation['project'], 'relayId': relay_scope['relayId'],
                           'generation': relay_scope['generation'], 'runtimeId': '0' * 32}
                plan = read_community_disclosure_launch_plan(controller.directory, binding)
                if plan is None or plan['operationId'] is not None:
                    raise ValueError('Community disclosure Host has no clean activated scope')
                ordered_scope = {key: plan['scope'][key] for key in
                    ('project', 'serverId', 'cutoverDigest', 'relayId', 'generationId')}
                result = {'version': 1, 'scope': ordered_scope,
                          'publicKey': identity['publicKey'], 'issuerKeyId': identity['issuerKeyId']}
            if _relay_stopped_supervisor(controller) != stopped or controller.qualified_relay_scope() != relay_scope:
                raise ValueError('Relay installation changed during Community disclosure Host activation')
        print(json.dumps(result, separators=(',', ':')))
        return 0
    if args.action == 'reset':
        controller.reset_relay_authority(args.previous_relay_id, args.previous_generation,
                                         args.relay_id, args.generation)
        return 0
    if args.action in ('wipe-proposal', 'wipe-confirmed'):
        _require_relay_systemd(args)
        from .relay_checkpoint_storage import confirm_linux_wipe, preview_linux_wipe

        def stopped_supervisor():
            return _relay_stopped_supervisor(controller)

        result = (preview_linux_wipe(controller, stopped_supervisor) if args.action == 'wipe-proposal'
                  else confirm_linux_wipe(controller, args.proposal, stopped_supervisor))
        print(json.dumps(result, separators=(',', ':')))
        return 0
    if args.action in ('reset-proposal', 'reset-confirmed'):
        _require_relay_systemd(args)
        def stopped_supervisor():
            return _relay_stopped_supervisor(controller)
        if args.action == 'reset-proposal':
            print(json.dumps(controller.propose_relay_reset(stopped_supervisor)))
            return 0
        if not args.yes:
            raise ValueError('Relay generation reset requires confirmation')
        with lock(controller.directory/'relay-registration.lock', timeout=0):
            try:
                controller.confirm_relay_reset(args.proposal, stopped_supervisor)
            except RelayResetProposalChanged:
                print('{"status":"conditions-changed"}')
                return 1
        return 0
    if args.action == 'room-candidate':
        from .relay_checkpoint_archive import prepare_relay_recovery_room
        if not 1 <= args.timeout_seconds <= 3600:
            raise ValueError('Invalid Relay room candidate timeout')
        if args.yes != args.select_community:
            raise ValueError('Community volume selection requires both --select-community and --yes')
        if args.candidate_receipt is not None and (not args.select_community
                or not re.fullmatch(r'[a-f0-9]{64}', args.candidate_receipt)):
            raise ValueError('Candidate receipt requires confirmed Community volume selection')
        options = dict(deadline=time.monotonic() + args.timeout_seconds, attachment_limit=args.attachment_limit,
                       byte_limit=args.relay_byte_limit, room_byte_limit=args.room_byte_limit)
        if args.candidate_receipt is not None:
            options['expected_candidate'] = args.candidate_receipt
        receipt = (controller.select_relay_recovery_community(args.checkpoint, **options) if args.select_community
                   else prepare_relay_recovery_room(controller, args.checkpoint, **options, verify_only=args.verify_only))
        print(json.dumps({'status': 'selected' if args.select_community else 'prepared',
                          'checkpointOperation': receipt['checkpointOperation'], 'candidateVolume': receipt['volume'],
                          'selected': args.select_community}))
        return 0
    _require_relay_systemd(args)
    if args.action == 'capacity-scope':
        scope = controller.qualified_relay_scope()
        if _relay_supervisor_state() == 'active':
            from .relay_checkpoint_operator import observe_relay_checkpoint_operator
            pid = _relay_supervisor_main_pid()
            scope['runtimeId'] = observe_relay_checkpoint_operator(_RELAY_SUPERVISOR_RUNTIME, pid)
            if _relay_supervisor_main_pid() != pid:
                raise ValueError('Relay supervisor changed during scope observation')
        print(json.dumps(scope, sort_keys=True, separators=(',', ':')))
        return 0
    if args.action == 'status':
        print(json.dumps(_relay_authority_status(controller)))
        return 0
    if args.action == 'register':
        with lock(controller.directory/'relay-registration.lock', timeout=5):
            _ensure_relay_notify_unit(controller, _registered_relay_unit(controller, required=False))
        return 0
    if args.action in ('start', 'restart'):
        with lock(controller.directory/'relay-registration.lock', timeout=5):
            _ensure_relay_notify_unit(controller, _registered_relay_unit(controller), closed_launch=True)
            run(['systemctl', args.action, _RELAY_SUPERVISOR_SERVICE])
        return 0
    if args.action == 'publish-room-checkpoint':
        from .relay_checkpoint_archive import publish_retired_relay_room
        if not args.yes:
            raise ValueError('Relay room checkpoint publication requires confirmation')
        with lock(controller.directory/'relay-registration.lock', timeout=5):
            _registered_relay_unit(controller)
            if _relay_supervisor_state() not in ('inactive', 'failed'):
                raise ValueError('Relay supervisor must be stopped before retrying publication')
            publish_retired_relay_room(controller, args.checkpoint, deadline=time.monotonic() + 300,
                                       attachment_limit=4096, byte_limit=64 * 1024**3, room_byte_limit=64 * 1024**3)
        print(json.dumps({'status': 'published', 'checkpointOperation': args.checkpoint}))
        return 0
    _registered_relay_unit(controller)
    if args.action == 'archive-status':
        from .relay_checkpoint_archive import observe_retired_relay_room
        from .relay_checkpoint_operator import observe_relay_checkpoint_operator
        capture_runtime = retry_operation = candidate = None
        supervisor = _relay_supervisor_state()
        try:
            if supervisor == 'active' and read_relay_overview(controller.directory)['hostState'] == 'checkpoint':
                capture_runtime = observe_relay_checkpoint_operator(_RELAY_SUPERVISOR_RUNTIME, _relay_supervisor_main_pid())
            elif supervisor in ('inactive', 'failed'):
                retry_operation, candidate = observe_retired_relay_room(controller, time.monotonic() + 2)
        except (OSError, ValueError, RuntimeError, sqlite3.Error, subprocess.SubprocessError):
            pass
        result = {'captureRuntime': capture_runtime, 'retryOperation': retry_operation}
        if candidate is not None:
            result['candidate'] = candidate
        print(json.dumps(result))
        return 0
    if args.action == 'checkpoint-room':
        from .relay_checkpoint_operator import request_relay_checkpoint
        if not args.yes or _relay_supervisor_state() != 'active':
            raise ValueError('Relay checkpoint requires confirmation and an active supervisor')
        expected = {} if args.runtime_id is None else {'expected_runtime': args.runtime_id}
        result = request_relay_checkpoint(_RELAY_SUPERVISOR_RUNTIME, _relay_supervisor_main_pid(), **expected)
        print(json.dumps(result))
        return 0 if result['status'] == 'published' else 1
    if args.action == 'capacity-identity':
        from .relay_checkpoint_operator import observe_relay_checkpoint_operator, request_relay_capacity_identity
        if not args.yes or _relay_supervisor_state() != 'active':
            raise ValueError('First capacity identity requires confirmation and an active supervisor')
        pid = _relay_supervisor_main_pid()
        runtime = args.runtime_id or observe_relay_checkpoint_operator(_RELAY_SUPERVISOR_RUNTIME, pid)
        result = request_relay_capacity_identity(_RELAY_SUPERVISOR_RUNTIME, pid, runtime)
        if _relay_supervisor_main_pid() != pid:
            result = {'status': 'runtime-changed'}
        print(json.dumps(result))
        return 0 if result['status'] == 'created' else 1
    if args.action == 'capacity-observation':
        from .relay_checkpoint_operator import observe_relay_checkpoint_operator, request_relay_capacity_observation
        if _relay_supervisor_state() != 'active':
            raise ValueError('Capacity observation requires an active supervisor')
        pid = _relay_supervisor_main_pid()
        runtime = args.runtime_id or observe_relay_checkpoint_operator(_RELAY_SUPERVISOR_RUNTIME, pid)
        result = request_relay_capacity_observation(_RELAY_SUPERVISOR_RUNTIME, pid, runtime)
        if _relay_supervisor_main_pid() != pid:
            result = {'status': 'runtime-changed'}
        print(json.dumps(result))
        return 0 if result['status'] == 'observed' else 1
    if args.action == 'capacity-init':
        from .relay_checkpoint_operator import observe_relay_checkpoint_operator, request_relay_capacity_empty_init
        if not args.yes or _relay_supervisor_state() != 'active':
            raise ValueError('Initial Host capacity requires confirmation and an active supervisor')
        pid = _relay_supervisor_main_pid()
        runtime = args.runtime_id or observe_relay_checkpoint_operator(_RELAY_SUPERVISOR_RUNTIME, pid)
        result = request_relay_capacity_empty_init(_RELAY_SUPERVISOR_RUNTIME, pid, runtime)
        if _relay_supervisor_main_pid() != pid:
            result = {'status': 'runtime-changed'}
        print(json.dumps(result))
        return 0 if result['status'] == 'ready' else 1
    if args.action == 'capacity-prepare-first':
        from .relay_checkpoint_operator import (observe_relay_checkpoint_operator,
            request_relay_capacity_empty_init)
        if not args.yes or _relay_supervisor_state() != 'active':
            raise ValueError('First Relay request requires confirmation and an active supervisor')
        pid = _relay_supervisor_main_pid()
        runtime = observe_relay_checkpoint_operator(_RELAY_SUPERVISOR_RUNTIME, pid)
        retained = controller.directory / 'relay-capacity-first-request.json'
        if not retained.exists() and not retained.is_symlink():
            from .relay_capacity_installed_identity import InstalledCapacityHostIdentity
            from .relay_operator_launch_plan import read_staged_plan
            identity = InstalledCapacityHostIdentity(controller.directory)
            scope = identity.current_scope()
            if read_staged_plan(controller.directory,
                    scope['relayID'], scope['relayGeneration']) is None:
                raise ValueError('No selected Relay operator plan')
            if request_relay_capacity_empty_init(_RELAY_SUPERVISOR_RUNTIME, pid, runtime) != {'status': 'ready'}:
                raise ValueError('Fresh empty Host capacity state is unavailable')
        path, raw, safe_retry = _prepare_relay_first_request(controller, runtime)
        if _relay_supervisor_main_pid() != pid:
            raise ValueError('Relay supervisor changed during request preparation')
        print(json.dumps({'status': 'prepared', 'request': str(path),
            'sha256': hashlib.sha256(raw).hexdigest(), 'safeRetry': safe_retry},
            sort_keys=True, separators=(',', ':')))
        return 0
    if args.action == 'capacity-first-policy':
        from .relay_checkpoint_operator import request_relay_capacity_first_policy
        from .relay_operator_launch_plan import require_first_policy_selection

        if not args.yes or _relay_supervisor_state() != 'active':
            raise ValueError('First Relay capacity policy requires confirmation and an active supervisor')
        # An operator must retain this exact request, including both operation
        # IDs, so an uncertain result can be reconciled without a new intent.
        descriptor = os.open(args.request, os.O_RDONLY | getattr(os, 'O_CLOEXEC', 0) |
                             getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
        with os.fdopen(descriptor, 'rb') as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ValueError('Capacity policy request must be a regular file')
            raw = source.read(4097)
        if len(raw) > 4096:
            raise ValueError('Capacity policy request exceeds limit')
        if args.expected_sha256 is not None and hashlib.sha256(raw).hexdigest() != args.expected_sha256:
            raise ValueError('First capacity policy file changed after confirmation')
        def unique_fields(pairs):
            record = {}
            for name, value in pairs:
                if name in record:
                    raise ValueError('Duplicate capacity policy field')
                record[name] = value
            return record
        request = json.loads(raw, object_pairs_hook=unique_fields)
        require_first_policy_selection(controller.directory, request)
        from .relay_operator_launch_plan import _read_regular
        retained = controller.directory / 'relay-capacity-first-request.json'
        with lock(controller.directory / 'operation.lock', timeout=5):
            if _read_regular(retained) != raw:
                raise ValueError('First Relay policy must match the one retained Host request')
        pid = _relay_supervisor_main_pid()
        result = request_relay_capacity_first_policy(_RELAY_SUPERVISOR_RUNTIME, pid, request)
        if _relay_supervisor_main_pid() != pid:
            result = {'status': 'runtime-changed'}
        print(json.dumps(result))
        return 0 if result['status'] == 'intent-published' else 1
    if args.action == 'capacity-stage-plan':
        from .relay_operator_launch_plan import stage_plan, MAX_BYTES
        from .relay_operator_launch_plan import _decode
        if not args.yes:
            raise ValueError('Operator confirmation required for staged Relay plan')
        if _relay_supervisor_state() != 'inactive':
            raise ValueError('Confirmed stopped Relay supervisor required for staged plan')
        descriptor = os.open(args.request, os.O_RDONLY | getattr(os, 'O_CLOEXEC', 0) |
                             getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
        with os.fdopen(descriptor, 'rb') as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ValueError('Relay plan request must be a regular file')
            raw = source.read(MAX_BYTES + 1)
        if args.expected_sha256 is not None and hashlib.sha256(raw).hexdigest() != args.expected_sha256:
            raise ValueError('Relay plan file changed after confirmation')
        candidate = _decode(raw)
        scope = controller.qualified_relay_scope()
        if (candidate['relayID'], candidate['relayGeneration']) != (scope['relayId'], scope['generation']):
            raise ValueError('Relay plan is not for the verified installed scope')
        selected = stage_plan(controller.directory, raw)
        print(json.dumps({'status': 'staged', 'relayID': selected['relayID'],
                          'relayGeneration': selected['relayGeneration']}))
        return 0
    if args.action == 'stop':
        # Serialize with an explicit start/restart. The static unit has
        # Restart=no; a later start must be a separate operator action.
        with lock(controller.directory/'relay-registration.lock', timeout=5):
            run(['systemctl', 'stop', _RELAY_SUPERVISOR_SERVICE])
        return 0
    if args.action != 'supervise':
        raise ValueError('Unknown Relay authority operation')

    def start_f7_closed_community():
        # A failed Relay startup may still launch an exact-qualified
        # Community-only bridge. The Controller records the closing barrier
        # before replacing the shared container; no Relay socket is issued.
        fallback = getattr(type(controller), 'start_f7_community_only', None)
        return fallback is not None and controller.start_f7_community_only()

    try:
        relay_id = controller.registered_relay_id(closed_launch=True)
    except (OSError, RuntimeError, ValueError):
        if start_f7_closed_community():
            return 0
        raise
    notify_address = _relay_supervisor_notify_address()
    from .relay_checkpoint_operator import RelayCheckpointOperator
    operator = RelayCheckpointOperator(controller, _RELAY_SUPERVISOR_RUNTIME)

    def terminate(_signum, _frame):
        raise SystemExit(0)

    def ready():
        operator.require_ready()
        _notify_relay_supervisor_ready(notify_address)

    previous = signal.signal(signal.SIGTERM, terminate)
    relay_failure = None
    try:
        # An existing independently witnessed capacity identity may receive
        # fresh Server observations. Missing or damaged capacity state leaves
        # the neutral lane absent; Community and the legacy authority run on.
        from .relay_capacity_installed_observer import installed_closed_observer_factory
        from .relay_capacity_records import CapacityRecordError
        try:
            capacity_factory = installed_closed_observer_factory(controller.directory,
                runtime_root=_RELAY_SUPERVISOR_RUNTIME)
        except (OSError, ValueError, CapacityRecordError):
            capacity_factory = None
        controller.serve_relay_authority(_RELAY_SUPERVISOR_RUNTIME, relay_id, preserve_mount=True, on_ready=ready,
                                         checkpoint_stage=operator.prepare_stage, checkpoint_job=operator.serve,
                                         operator_checkpoint=True,
                                         launch_guard=lambda: _linux_require_no_stop_intent(controller),
                                         capacity_wire_factory=capacity_factory,
                                         capacity_observation_only=capacity_factory is not None)
    except (OSError, RuntimeError, ValueError) as error:
        relay_failure = error
    finally:
        signal.signal(signal.SIGTERM, previous)
        operator.close()
    if relay_failure is not None and not start_f7_closed_community():
        raise relay_failure
    return 0

def arguments(argv):
    p = argparse.ArgumentParser(description='PawTalk VPS CLI / Управление VPS')
    p.add_argument('--root',default=default_root())
    p.add_argument('--lang',choices=['ru','en'])
    p.add_argument('--no-systemd',action='store_true',help='Container/local verification only')
    p.add_argument('--self-test',action='store_true')
    sub = p.add_subparsers(dest='command')
    install = sub.add_parser('install')
    for key in ['config','trust','server-manifest','manager-manifest','bundle','server-bundle']:
        install.add_argument('--'+key)
    install.add_argument('--bootstrap-docker',action='store_true')
    install.add_argument('--new',action='store_true')
    invitation = sub.add_parser('initial-admin')
    invitation.add_argument('--url',action='store_true')
    for name in ['status','doctor','logs','periodic','health','run-server','setup','tui','start']:
        sub.add_parser(name)
    sub.add_parser('check-windows-community-start')
    sub.add_parser('check-windows-community-start-ready')
    sub.add_parser('check-windows-community-bridge-candidate')
    sub.add_parser('prepare-windows-community-start')
    recovered = sub.add_parser('run-recovered-community')
    recovered.add_argument('operation')
    recovered.add_argument('fence_handle')
    protected_reset = sub.add_parser('run-protected-reset-community')
    protected_reset.add_argument('operation')
    protected_reset.add_argument('fence_handle')
    protected_health = sub.add_parser('check-protected-reset-community-health')
    protected_health.add_argument('operation')
    stop = sub.add_parser('stop')
    stop.add_argument('--yes',action='store_true')
    settings = sub.add_parser('settings')
    settings.add_argument('--apply',action='store_true')
    desktop = sub.add_parser('desktop')
    desktop.add_argument('action',choices=['snapshot','relay-overview','relay-operations','relay-intake','relay-warning-settings','apply','initial-admin','backup-create','backup-restore','backup-delete','diagnostics','logs','check-updates','check-server-updates','install-manager-update','install-server-update','inspect-server-package','install-server-package','setup-server'])
    sub.add_parser('manager-install')
    config = sub.add_parser('configure')
    config.add_argument('values',nargs='+',help='PAWTALK_FIELD=value')
    config.add_argument('--yes',action='store_true')
    for name in ['update','manager']:
        update = sub.add_parser(name)
        update.add_argument('action',choices=['check','now'])
        update.add_argument('--manifest')
        update.add_argument('--details',action='store_true')
        if name == 'manager':
            update.add_argument('--bundle')
    backup = sub.add_parser('backup')
    backup.add_argument('action',choices=['create','list','restore','delete'])
    backup.add_argument('name',nargs='?')
    backup.add_argument('--yes',action='store_true')
    backup.add_argument('--json',action='store_true')
    backup.add_argument('--trust')
    migration = sub.add_parser('migration')
    migration.add_argument('action',choices=['prepare','status','activate','rollback'])
    migration.add_argument('--yes',action='store_true')
    migration.add_argument('--approval',type=Path)
    sub.add_parser('relay-operations', help='Read recent local Relay diagnostics')
    inventory = sub.add_parser('relay-grant-inventory', help='Read active Relay grants as local host operator')
    inventory.add_argument('--cursor', default='')
    intake = sub.add_parser('relay-intake', help='Control intake on the active qualified local Relay')
    intake.add_argument('action', choices=('status', 'pause', 'resume'))
    intake.add_argument('--runtime')
    intake.add_argument('--head', help='Use current with status or pass its head token to pause or resume')
    operator = sub.add_parser('relay-operator', help='Read or change explicit Relay scopes for a protected device on this host')
    operator.add_argument('action', choices=('show', 'set', 'revoke'))
    operator.add_argument('device', help='Exact protected Community device ID')
    operator.add_argument('--runtime', help='Runtime ID returned by relay-operator show')
    operator.add_argument('--binding', help='Device binding returned by relay-operator show')
    operator.add_argument('--expected-revision', type=int, help='Assignment revision returned by relay-operator show')
    operator.add_argument('--scope', action='append', default=[], help='An explicit Relay scope, repeat once per permission')
    relay_authority = sub.add_parser('relay-authority')
    relay_action = relay_authority.add_subparsers(dest='action', required=True)
    relay_provision = relay_action.add_parser('provision')
    relay_provision.add_argument('--relay-id', required=True)
    relay_provision.add_argument('--generation', required=True)
    relay_deny = relay_action.add_parser('activate-deny-policy',
                                         help='Promote a stopped, clean Relay to protected deny policy protocol 3')
    relay_deny.add_argument('--yes', action='store_true', required=True)
    disclosure_key = relay_action.add_parser('community-disclosure-key',
        help='Create or read the non-replaceable Linux Host issuer for shared Community proofs')
    disclosure_key.add_argument('--yes', action='store_true', required=True)
    disclosure_arm = relay_action.add_parser('community-disclosure-arm',
        help='Arm one irreversible shared Community Host genesis for the next exact Relay launch')
    disclosure_arm.add_argument('--server-id', required=True)
    disclosure_arm.add_argument('--cutover-digest', required=True)
    disclosure_arm.add_argument('--yes', action='store_true', required=True)
    disclosure_migrate = relay_action.add_parser('community-disclosure-migrate',
        help='Arm one Host-verified migration of an existing clean shared Community scope')
    disclosure_migrate.add_argument('--server-id', required=True)
    disclosure_migrate.add_argument('--cutover-digest', required=True)
    disclosure_migrate.add_argument('--yes', action='store_true', required=True)
    relay_action.add_parser('community-disclosure-bundle',
        help='Export a clean activated Host public-key pin directly from Linux Manager')
    relay_reset = relay_action.add_parser('reset')
    for name in ('previous-relay-id', 'previous-generation', 'relay-id'):
        relay_reset.add_argument('--'+name, required=True)
    relay_reset.add_argument('--generation', help='resume only the reset with this recorded generation')
    relay_reset.add_argument('--yes', action='store_true', required=True)
    relay_action.add_parser('reset-proposal', help='Read a generation reset proposal for the stopped supervisor')
    reset_confirmed = relay_action.add_parser('reset-confirmed', help='Apply an exact confirmed generation reset proposal')
    reset_confirmed.add_argument('--proposal', required=True)
    reset_confirmed.add_argument('--yes', action='store_true', required=True)
    checkpoint = relay_action.add_parser('checkpoint-room', help='Stop the current Server and publish a paired recovery archive')
    checkpoint.add_argument('--yes', action='store_true', required=True, help='confirm stopping Community and Relay')
    checkpoint.add_argument('--runtime-id', help='require this exact observed supervisor runtime')
    capacity_identity = relay_action.add_parser('capacity-identity',
                                                help='Create first Host capacity identity from a live Server F witness')
    capacity_identity.add_argument('--runtime-id', help='optionally require this exact observed supervisor runtime')
    capacity_identity.add_argument('--yes', action='store_true', required=True)
    capacity_observation = relay_action.add_parser('capacity-observation',
        help='Check a fresh exact-process F/S/C observation; this does not authorize Relay')
    capacity_observation.add_argument('--runtime-id', help='optionally require this exact supervisor runtime')
    capacity_init = relay_action.add_parser('capacity-init',
        help='Explicitly create empty Host capacity journals after exact F/S/C observation; no policy or OPEN')
    capacity_init.add_argument('--runtime-id', help='optionally require this exact supervisor runtime')
    capacity_init.add_argument('--yes', action='store_true', required=True)
    capacity_first = relay_action.add_parser('capacity-first-policy',
        help='Publish one exact first Relay capacity intent from a retained JSON request; no implicit retry')
    capacity_first.add_argument('--request', required=True, help='path to the exact retained JSON request')
    capacity_first.add_argument('--expected-sha256', help='require these exact confirmed request bytes')
    capacity_first.add_argument('--yes', action='store_true', required=True)
    capacity_prepare = relay_action.add_parser('capacity-prepare-first',
        help='Initialize empty Host journals and retain one exact first policy request')
    capacity_prepare.add_argument('--yes', action='store_true', required=True)
    capacity_stage = relay_action.add_parser('capacity-stage-plan',
        help='Stage exact operator limits for the next closed Linux Relay launch')
    capacity_stage.add_argument('--request', required=True, help='path to canonical v2 operator plan JSON')
    capacity_stage.add_argument('--expected-sha256', help='require these exact confirmed plan bytes')
    capacity_stage.add_argument('--yes', action='store_true', required=True)
    relay_action.add_parser('capacity-scope', help='Read the verified installed Relay identity and current supervisor runtime')
    relay_action.add_parser('archive-status', help='Read current checkpoint and recovery publication options')
    publish_checkpoint = relay_action.add_parser('publish-room-checkpoint', help='Finish publication for an already retired writer')
    publish_checkpoint.add_argument('--checkpoint', required=True)
    publish_checkpoint.add_argument('--yes', action='store_true', required=True)
    room_candidate = relay_action.add_parser('room-candidate')
    room_candidate.add_argument('--checkpoint', required=True)
    candidate_action = room_candidate.add_mutually_exclusive_group()
    candidate_action.add_argument('--verify-only', action='store_true')
    candidate_action.add_argument('--select-community', action='store_true')
    room_candidate.add_argument('--yes', action='store_true')
    room_candidate.add_argument('--candidate-receipt', help='select only the exact confirmed candidate receipt')
    room_candidate.add_argument('--timeout-seconds', type=int, default=300)
    room_candidate.add_argument('--attachment-limit', type=int, default=4096)
    room_candidate.add_argument('--relay-byte-limit', type=int, default=64 * 1024**3)
    room_candidate.add_argument('--room-byte-limit', type=int, default=64 * 1024**3)
    for name in ('register', 'start', 'stop', 'restart', 'status', 'supervise'):
        relay_action.add_parser(name)
    relay_action.add_parser('wipe-proposal', help='Review an exact stopped Relay generation before deleting its data')
    wipe = relay_action.add_parser('wipe-confirmed', help='Delete data of the confirmed stopped Relay generation and disable it')
    wipe.add_argument('--proposal', required=True)
    wipe.add_argument('--yes', action='store_true', required=True)
    uninstall = sub.add_parser('uninstall')
    uninstall.add_argument('--keep-data',action='store_true',required=True)
    uninstall.add_argument('--yes',action='store_true')
    args = p.parse_args(argv)
    if args.command == 'relay-authority' and args.action == 'room-candidate' and args.yes != args.select_community:
        p.error('Community volume selection requires both --select-community and --yes')
    if (args.command == 'relay-authority' and args.action == 'room-candidate' and args.candidate_receipt is not None
            and (not args.select_community or not re.fullmatch(r'[a-f0-9]{64}', args.candidate_receipt))):
        p.error('Candidate receipt requires confirmed Community volume selection')
    if not args.command and not args.self_test:
        p.error('Choose a command')
    return args


def handoff(command):
    """Wait through the verified installer on Windows; CRT exec returns early."""
    if WINDOWS:
        # Windows execv spawns a successor then exits the original PID with 0.
        # NSIS/SCM must instead observe the successor's completion and exit code.
        raise SystemExit(subprocess.call(command))
    os.execv(command[0],command)


UNFETCHED = object()


def discover_desktop(component,keys):
    deadline=time.monotonic()+15
    def get(url,limit=1024*1024,api=False):
        remaining=deadline-time.monotonic()
        if remaining<=0: raise TimeoutError('Update check timed out')
        return release.fetch(url,limit,api,timeout=min(5,remaining),attempts=1)
    return release.discover(component,keys,get=get)


def desktop_updates(controller,keys,install=False,*,component='manager',found=UNFETCHED):
    config,state = controller.config(),controller.state()
    try:
        if found is UNFETCHED: found = discover_desktop(component,keys)
    except (OSError,ValueError,RuntimeError):
        save(controller.directory/(component+'-update.json'),dict(status='check-failed',checkedAt=int(time.time())))
        publish_desktop_status(controller)
        raise
    from .native import installed_desktop_version, manager_installer_field
    if WINDOWS and component == 'manager' and found is not None:
        field = manager_installer_field()
        if field == 'windowsTuiInstaller' and field not in found:
            found = None
    current=(installed_desktop_version() if WINDOWS else state['managerVersion']) if component=='manager' else state['version']
    available = found is not None and (release.semver(found['version']) > release.semver(current) or (component=='server' and state.get('localPackage') and release.semver(found['version'])==release.semver(current)))
    status = dict(status='available' if available else 'current',version=found['version'] if available else None,checkedAt=int(time.time()))
    save(controller.directory/(component+'-update.json'),status)
    if available and install:
        if component=='manager': bundles.activate(controller,found,keys)
        else: controller.update_server(found)
        status['status']='installing'
        if component=='server': status=dict(status='current',checkedAt=int(time.time()))
        save(controller.directory/(component+'-update.json'),status)
    publish_desktop_status(controller)
    return status


def desktop_check(controller,component,install=False,force=False):
    # Metadata requests must never hold the room's mutation/recovery lock.
    with lock(controller.directory/'operation.lock',timeout=10):
        keys=json.loads((controller.etc/'trust.json').read_text())
    try:
        found=discover_desktop(component,keys)
    except (OSError,ValueError,RuntimeError):
        with lock(controller.directory/'operation.lock',timeout=10):
            save(controller.directory/(component+'-update.json'),dict(status='check-failed',checkedAt=int(time.time())))
            publish_desktop_status(controller)
        raise
    with lock(controller.directory/'operation.lock',timeout=10):
        controller.recover()
        # Configuration may have changed while GitHub was being contacted.
        auto=install and (force or controller.config()['PAWTALK_'+component.upper()+'_AUTO_UPDATE']=='true')
        return desktop_updates(controller,keys,install=auto,component=component,found=found)


def windows_periodic(controller):
    for component in ('manager','server'):
        try:
            status=desktop_check(controller,component,install=True)
            if status['status']=='installing': break
        except (OSError,ValueError,RuntimeError):
            pass # Independent checks retry on the next service tick.
    return 0


def publish_desktop_status(controller):
    if not WINDOWS: return
    from .native import manager_values, installed_desktop_version, manager_installer_field
    if manager_installer_field() == 'windowsTuiInstaller': return
    file=controller.directory/'manager-update.json'
    status=json.loads(file.read_text()) if file.exists() else dict(status='idle')
    config=manager_values(controller)
    installed=controller.state_file.exists() and not (controller.directory/'setup.json').exists()
    value=dict(update=status,language=config['PAWTALK_LANGUAGE'],autoManager=config['PAWTALK_MANAGER_AUTO_UPDATE']=='true',serverVersion=controller.state()['version'] if installed else '0.0.0',managerVersion=installed_desktop_version(),setupRequired=not installed)
    # The install directory has a different ACL policy from private room data.
    # Only the host publishes this allowlisted, nonsecret document for the UI.
    if host('publish-desktop-status',controller.root,input=json.dumps(value).encode()).returncode:
        raise ValueError('Unable to publish Manager status')


def _windows_relay_runtime_overview(controller, *, operations=False, inventory_cursor=None, include_intake=False):
    def observe():
        try:
            verb = 'relay-operations-status' if operations else 'relay-runtime-status'
            if inventory_cursor is not None:
                response = host('relay-grant-inventory-native', controller.root, input=inventory_cursor.encode('ascii'), timeout=4)
            else:
                response = host(verb, controller.root, timeout=4)
            if response.returncode == 0 and 0 < len(response.stdout) <= 4097:
                return json.loads(response.stdout)
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
            pass
        return None

    return read_windows_relay_overview(controller.directory, observe if WINDOWS else None,
                                       operations=operations, inventory_cursor=inventory_cursor, include_intake=include_intake)


def desktop_execute(controller,action,request):
    if action == 'relay-operations':
        if not WINDOWS or request:
            raise ValueError('Invalid Relay journal request')
        return relay_operations_report(controller)
    if action == 'relay-intake':
        if (not WINDOWS or set(request) != {'action', 'runtimeId', 'headToken'}
                or request['action'] not in ('pause', 'resume')
                or not valid_checkpoint_id(request['runtimeId']) or not isinstance(request['headToken'], str)
                or re.fullmatch(r'[a-f0-9]{64}', request['headToken']) is None):
            raise ValueError('Invalid Relay intake request')
        return _windows_relay_intake(controller, request['action'], request['runtimeId'], request['headToken'])
    if action == 'relay-overview':
        if request:
            raise ValueError('Invalid Relay overview request')
        overview = _windows_relay_runtime_overview(controller, include_intake=True)
        intake = overview.pop('intakeControl', None)
        if intake is not None:
            try:
                status = _windows_relay_intake(controller, 'status', intake['runtimeId'], intake['headToken'], timeout=2)
                mode = 'running' if intake['action'] == 'pause' else 'paused-ingress'
                if status == {'mode': mode, 'runtimeId': intake['runtimeId'], 'changed': False}:
                    overview['intakeControl'] = intake
            except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
                pass  # Older Server can report a mode without supporting control.
        try:
            warnings = _relay_warning_preferences(controller.directory)
        except (OSError, ValueError):
            warnings = None
        return {**overview, 'warningSettings': warnings}
    if action == 'relay-warning-settings':
        if request.keys() != {'values', 'expected'}:
            raise ValueError('Invalid Relay warning settings request')
        expected = _relay_warning_values(request['expected'])
        values = _relay_warning_values(request['values'])
        return {'warningSettings': _relay_warning_preferences(controller.directory, values, expected)}
    if action == 'snapshot':
        if hasattr(controller,'_setup_stage'): controller._setup_stage = 'snapshot-publish'
        publish_desktop_status(controller)
        if hasattr(controller,'_setup_stage'): controller._setup_stage = 'snapshot-state'
        if WINDOWS and (not controller.state_file.exists() or (controller.directory/'setup.json').exists()):
            from .native import manager_values,installed_desktop_version
            return dict(setupRequired=True,values=manager_values(controller),serverVersion='0.0.0',managerVersion=installed_desktop_version(),initialized=None,serverLocal=False,backups=[],update=dict(status='idle'),serverUpdate=dict(status='idle'))
        updates=controller.directory/'manager-update.json'
        server_updates=controller.directory/'server-update.json'
        backup_status = getattr(controller.runtime, 'backup_archive_status', None) if WINDOWS else None
        values=controller.config()
        state=controller.state()
        if hasattr(controller,'_setup_stage'): controller._setup_stage = 'snapshot-runtime'
        initialized=controller.runtime.initialized(state,values)
        if hasattr(controller,'_setup_stage'): controller._setup_stage = 'snapshot-backup'
        return dict(setupRequired=False,values=values,serverVersion=state['version'],
                    initialized=initialized,
                    serverLocal=bool(state.get('localPackage')),
                    managerVersion=state['managerVersion'],
                    update=json.loads(updates.read_text()) if updates.exists() else dict(status='idle'),
                    serverUpdate=json.loads(server_updates.read_text()) if server_updates.exists() else dict(status='idle'),
                    backups=[dict(name=p.name,created=int(p.stat().st_mtime)) for p in sorted(controller.backups.glob('backup-*'),reverse=True) if p.is_dir() and re.fullmatch(r'backup-[a-f0-9]{12}',p.name)],
                    **({'backupArchiveStatus': backup_status() if backup_status else 'unverified'} if WINDOWS else {}))
    if action == 'setup-server':
        from .native import setup_server
        setup_server(controller,request,Path(__file__).resolve().parent.parent)
        return None
    if action == 'apply':
        if WINDOWS and (not controller.state_file.exists() or (controller.directory/'setup.json').exists()):
            from .native import manager_values
            old=manager_values(controller)
            if not isinstance(request,dict) or set(request)!={'expected','values'} or request['expected']!=old: raise ValueError('Settings changed elsewhere')
            values=request['values']
            if not isinstance(values,dict) or set(values)!=SETTINGS_FIELDS: raise ValueError('Invalid settings fields')
            write_config(controller.etc/'config.env',validate({**old,**values}))
        else: apply_settings(controller,request)
        return desktop_execute(controller,'snapshot',{})
    if action=='inspect-server-package':
        from .native import inspect_server_package
        return inspect_server_package(controller,request.get('path',''))
    if action=='install-server-package':
        from .native import install_server_package
        install_server_package(controller,request.get('id'))
        save(controller.directory/'server-update.json',dict(status='idle'))
        return desktop_execute(controller,'snapshot',{})
    if action == 'initial-admin':
        value=controller.runtime.invitation(controller.state(),controller.config())
        if value is None: return dict(unavailable=True)
        return value
    if action == 'backup-create':
        name=controller.create_backup()
        return dict(**desktop_execute(controller,'snapshot',{}),name=name)
    if action == 'backup-delete':
        controller.delete_backup(request.get('name'))
        return desktop_execute(controller,'snapshot',{})
    if action == 'backup-restore':
        name=request.get('name','')
        if not re.fullmatch(r'backup-[a-f0-9]{12}',name): raise ValueError('Invalid backup name')
        controller._require_backup_checkpoint()
        controller.restore(name)
        return desktop_execute(controller,'snapshot',{})
    if action == 'diagnostics':
        from .native import manager_values
        return doctor(controller,manager_values(controller)['PAWTALK_LANGUAGE'] if WINDOWS else controller.config()['PAWTALK_LANGUAGE'])
    if action == 'logs':
        file=controller.root/'var/log/pawtalk/server.log'
        if not file.exists(): return dict(text='')
        with file.open('rb') as stream:
            stream.seek(max(0,file.stat().st_size-65536)); text=stream.read().decode(errors='replace')
        text=re.sub(r'Initial room password[^\n]*','[redacted]',text)
        return dict(text=re.sub(r'pawtalk://\S+','[invitation redacted]',text))
    keys=json.loads((controller.etc/'trust.json').read_text())
    if action in ('check-updates','check-server-updates'): raise ValueError('Update checks require an unlocked network phase')
    if action == 'install-manager-update': return desktop_updates(controller,keys,install=True)
    if action == 'install-server-update':
        found=release.discover('server',keys)
        if found and release.semver(found['version'])>release.semver(controller.state()['version']): controller.update_server(found)
        save(controller.directory/'server-update.json',dict(status='current',checkedAt=int(time.time())))
        return desktop_execute(controller,'snapshot',{})
    raise ValueError('Unknown desktop operation')


def desktop_main(root,action):
    if not WINDOWS or not admin():
        print(json.dumps(dict(error='permission'))); return 1
    try:
        raw=sys.stdin.buffer.read(65537)
        if len(raw)>65536: raise ValueError('Request too large')
        request=release.loads(raw or b'{}') if action in ('relay-warning-settings', 'relay-intake') else json.loads(raw or b'{}')
        if not isinstance(request,dict): raise ValueError('Invalid request')
        protect(root)
        controller=Controller(root)
        if action == 'relay-warning-settings':
            # Presentation-only preferences have their own compare-and-set lock.
            value=desktop_execute(controller,action,request)
            print(json.dumps(dict(value=value),ensure_ascii=False)); return 0
        if (not controller.state_file.exists() or (controller.directory/'setup.json').exists()) and action not in ('snapshot','relay-overview','relay-operations','apply','setup-server','inspect-server-package','logs','diagnostics'): raise ValueError('No installed room')
        if action in ('snapshot','relay-overview','relay-operations','relay-intake','logs','diagnostics'):
            # The protected Relay transition acquires operation.lock through Server.
            # Read-only views also run without an outer operation lock.
            value=desktop_execute(controller,action,request)
            print(json.dumps(dict(value=value),ensure_ascii=False)); return 0
        if action in ('check-updates','check-server-updates'):
            value=desktop_check(controller,'server' if action=='check-server-updates' else 'manager')
            print(json.dumps(dict(value=value),ensure_ascii=False)); return 0
        if action in ('install-manager-update','install-server-update'):
            component='server' if action=='install-server-update' else 'manager'
            value=desktop_check(controller,component,install=True,force=True)
            if component=='server': value=desktop_execute(controller,'snapshot',{})
            print(json.dumps(dict(value=value),ensure_ascii=False)); return 0
        with lock(controller.directory/'operation.lock',timeout=10):
            if (not controller.state_file.exists() or (controller.directory/'setup.json').exists()) and action not in ('apply','setup-server','inspect-server-package'): raise ValueError('No installed room')
            if action in ('backup-create', 'backup-restore'):
                controller._require_backup_checkpoint()
            if action == 'setup-server': controller._setup_stage = 'recover'
            controller.recover()
            value=desktop_execute(controller,action,request)
        if action == 'setup-server':
            # Installation is committed before the public UI status is
            # published. Snapshot is read-only and must not keep the Manager
            # operation lock across the separate native publisher process.
            controller._setup_stage = 'snapshot-publish'
            value=desktop_execute(controller,'snapshot',{})
        print(json.dumps(dict(value=value),ensure_ascii=False)); return 0
    except WindowsBackupCheckpointError as error:
        code = 'backupRelayCheckpointRequired' if error.status == 'checkpoint-required' else 'backupRelayEnrollmentUnverified'
        print(json.dumps(dict(error=code))); return 1
    except (OSError,ValueError,RuntimeError,KeyError) as error:
        message=str(error)
        code='noCompatibleServer' if 'No compatible published Server' in message else 'alreadyConfigured' if 'already configured' in message else 'portsOccupied' if 'ports are occupied' in message else 'conflict' if 'changed elsewhere' in message else 'busy' if 'lock' in message.lower() or 'operation is' in message.lower() else 'failed'
        response=dict(error=code)
        stage=getattr(locals().get('controller'),'_setup_stage',None)
        if action == 'setup-server' and stage in ('recover','request','candidate','preflight','package','journal','volume','start','manager-service','snapshot-publish','snapshot-state','snapshot-runtime','snapshot-backup'):
            response['setupStage']=stage
        print(json.dumps(response)); return 1


def _linux_stop_intent_path(controller):
    return controller.directory / 'community-stop-intent.json'


def _linux_stop_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=True).encode('ascii')).hexdigest()


def _linux_stop_intent(controller):
    if WINDOWS:
        return None
    path = _linux_stop_intent_path(controller)
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    if len(raw) > 1024:
        raise ValueError('Invalid pending Community stop intent')
    value = json.loads(raw)
    if (not isinstance(value, dict) or set(value) != {'schema', 'operation', 'state', 'config'}
            or value['schema'] != 1 or any(not isinstance(value[key], str) or
            re.fullmatch(r'[a-f0-9]{32}' if key == 'operation' else r'[a-f0-9]{64}', value[key]) is None
            for key in ('operation', 'state', 'config'))):
        raise ValueError('Invalid pending Community stop intent')
    return value


def _linux_stop_snapshot(controller, state, config):
    return {'state': _linux_stop_digest(state), 'config': _linux_stop_digest(config)}


def _linux_require_no_stop_intent(controller):
    if _linux_stop_intent(controller) is not None:
        raise ValueError('Complete the pending Community stop with an explicit stop retry')


def _linux_stop_lease(controller, command):
    if WINDOWS or command != 'stop':
        return contextlib.nullcontext()
    return lock(controller.directory / 'community-stop-lease.lock', timeout=0)


def main(argv=None):
    args = arguments(argv)
    lang,source = args.lang or 'ru',Path(__file__).resolve().parent.parent
    if args.command == 'desktop':
        return desktop_main(args.root,args.action)
    if args.self_test:
        modules = bundles.MODULES
        package = source/'pawtalk_manager'
        if not WINDOWS:
            receipt = source.parent/'verified.json'
            installed = json.loads(receipt.read_text(encoding='utf-8')) if receipt.is_file() else {}
            installed_relay = installed.get('linuxRelay') is True
            if installed_relay or any((package/f'{module}.py').exists() for module in bundles.LINUX_RELAY_MODULES):
                modules = modules | bundles.LINUX_RELAY_MODULES
            if installed.get('linuxRelayPolicy') is True:
                modules = modules | bundles.LINUX_RELAY_DENY_POLICY_MODULES | {'relay_operations'}
            if installed.get('linuxRelayDenyBootstrap') is True:
                modules = modules | bundles.LINUX_RELAY_BOOTSTRAP_MODULES
            if installed.get('linuxRelayOperatorPlan') is True:
                modules = modules | bundles.LINUX_RELAY_OPERATOR_MODULES
            # During staging there is no receipt yet. Compile every optional
            # module present in the exact archive before it becomes executable.
            modules = modules | {name for name in ({'relay_operations'} | bundles.LINUX_RELAY_OPERATOR_MODULES)
                                 if (package/f'{name}.py').exists()}
        for module in modules:
            compile((package/f'{module}.py').read_text(encoding='utf-8'),module,'exec')
        if not WINDOWS:
            for module in sorted(modules & ({'relay_operations'} | bundles.LINUX_RELAY_OPERATOR_MODULES)):
                importlib.import_module('.'+module, __package__)
        release.semver((source_file(source, 'VERSION')).read_text().strip())
        if not (source_file(source, 'compose.server.yaml')).is_file():
            return 1
        print('PawTalk manager protocol 1 OK')
        return 0
    try:
        if args.command in ('check-windows-community-start', 'check-windows-community-start-ready',
                            'check-windows-community-bridge-candidate'):
            if not WINDOWS:
                raise ValueError('Windows service operation')
            # The Go host holds registration; the caller can hold the
            # operation lock. This child only reads the current launch plan.
            from .native import (check_windows_community_start, check_windows_community_start_ready,
                                 check_windows_community_bridge_candidate)
            if args.command == 'check-windows-community-start-ready':
                check_windows_community_start_ready(args.root)
            elif args.command == 'check-windows-community-bridge-candidate':
                check_windows_community_bridge_candidate(args.root)
            else:
                check_windows_community_start(args.root)
            return 0
        if args.command == 'prepare-windows-community-start':
            if not WINDOWS or not admin():
                raise ValueError('Privileged Windows service operation')
            from .native import prepare_windows_community_start
            prepare_windows_community_start(args.root)
            return 0
        if args.command in ('run-server', 'run-recovered-community', 'run-protected-reset-community'):
            if not WINDOWS:
                raise ValueError('Windows service operation')
            from .native import serve, serve_recovered_community, serve_protected_reset_community
            if args.command == 'run-recovered-community':
                return serve_recovered_community(args.root, args.operation, args.fence_handle)
            if args.command == 'run-protected-reset-community':
                return serve_protected_reset_community(args.root, args.operation, args.fence_handle)
            return serve(args.root)
        if args.command == 'check-protected-reset-community-health':
            if not WINDOWS:
                raise ValueError('Windows service operation')
            from .native import check_protected_reset_community_health
            print(check_protected_reset_community_health(args.root, args.operation))
            return 0
        if not admin():
            raise ValueError(text('tui_admin_windows',lang) if WINDOWS and args.command == 'tui' else 'Run with sudo/root')
        if args.command == 'relay-grant-inventory':
            return relay_grant_inventory_command(Controller(args.root), args.cursor)
        if args.command == 'relay-intake':
            if args.action != 'status':
                _linux_require_no_stop_intent(Controller(args.root))
            return relay_intake_command(Controller(args.root), args.action, args.runtime, args.head)
        if args.command == 'relay-operator':
            _linux_require_no_stop_intent(Controller(args.root))
            return relay_operator_command(Controller(args.root), args)
        if WINDOWS:
            protect(args.root)
        controller = Controller(args.root)
        if args.command == 'relay-operations':
            return relay_operations_command(controller)
        if args.command == 'relay-authority':
            if args.action not in ('status', 'supervise'):
                _linux_require_no_stop_intent(controller)
            return relay_authority_command(controller, args)
        if args.command == 'tui':
            return tui_main(args,lang,controller)
        if args.command=='manager-install':
            if not WINDOWS: raise ValueError('Windows Manager operation')
            from .native import install_manager_only
            with lock(controller.directory/'operation.lock',timeout=10):
                install_manager_only(controller,source,lang)
                publish_desktop_status(controller)
            return 0
        if WINDOWS and args.command=='periodic':
            return windows_periodic(controller)
        if args.command == 'install' and args.server_bundle:
            if not WINDOWS:
                raise ValueError('--server-bundle is for Windows; Linux uses the signed image digest')
            controller.runtime.server_bundle = args.server_bundle
        # The freshly started maintenance service may briefly own this lock.
        # Let the interactive invitation request wait; watchdog/mutations remain
        # nonblocking so stopping maintenance from a foreground operation cannot deadlock.
        with (_linux_stop_lease(controller, args.command),
              lock(controller.directory/'operation.lock',timeout=10 if args.command in ('initial-admin','settings') else 0) as release_lock):
            pending_stop = _linux_stop_intent(controller)
            if pending_stop is not None:
                if args.command != 'stop':
                    raise ValueError('Complete the pending Community stop with an explicit stop retry')
                if args.command == 'stop' and _linux_stop_snapshot(controller, controller.state(), controller.config()) != {
                        key: pending_stop[key] for key in ('state', 'config')}:
                    raise ValueError('Pending Community stop belongs to a different installation')
            if ((args.command == 'install' or args.command == 'backup' and args.action == 'restore')
                    and not controller.state_file.exists()
                    and release.has_relay_recovery_evidence(controller.directory)):
                raise ValueError('Recover the verified Host installation state before reinstalling or restoring this room')
            if (not WINDOWS and args.command not in ('status', 'doctor')
                    and bundles.linux_relay_state_present(controller)
                    and not bundles.has_required_linux_relay_modules(controller)):
                if (args.command != 'manager' or args.action != 'now' or not args.manifest
                        or controller.journal.exists()):
                    raise ValueError('Restore a verified Manager package with Linux Relay support before changing this installation')
            if (not WINDOWS and args.command not in ('status', 'doctor', 'health', 'start', 'stop')
                    and controller.relay_recovery.reset_lock_file.exists()):
                # Holding operation.lock also fences reset startup after this probe.
                with controller.relay_recovery.reset_runtime_lease():
                    controller.require_no_stranded_relay_reset()
            if args.lang is None and controller.state_file.exists():
                lang = controller.config()['PAWTALK_LANGUAGE']
            if args.command == 'health':
                print(controller.watchdog())
                return 0
            if args.command == 'start' and controller.resume_interrupted_relay_community(explicit=True) is not None:
                print(text('changed',lang))
                return 0
            if args.command == 'settings':
                if not controller.state_file.exists() or (args.apply and not WINDOWS):
                    raise ValueError('Settings unavailable')
                if WINDOWS:
                    controller.recover()
                if args.apply:
                    raw = sys.stdin.buffer.read(32769)
                    if len(raw) > 32768:
                        raise ValueError('Settings request too large')
                    changed = apply_settings(controller,json.loads(raw))
                else:
                    changed = False
                print(json.dumps(dict(values=controller.config(),changed=changed)))
                return 0
            if args.command in ('status','doctor'):
                print(json.dumps(doctor(controller,lang),ensure_ascii=False,indent=2))
                return 0
            if args.command == 'initial-admin':
                if not controller.state_file.exists():
                    raise ValueError('No installed server')
                result = controller.runtime.invitation(controller.state(),controller.config())
                if result is None:
                    print(text('invitation_unavailable',lang),file=sys.stderr)
                    return 2
                if args.url:
                    sys.stdout.write(result['url'])
                else:
                    print(json.dumps(result,ensure_ascii=False))
                return 0
            if args.command == 'install':
                existing = controller.state_file.exists()
                if args.new and existing:
                    raise ValueError(text('existing',lang))
                if existing:
                    directory = controller.root/'opt/pawtalk-manager/versions'/controller.state()['managerVersion']
                    if (not WINDOWS and bundles.linux_relay_state_present(controller)
                            and not bundles.has_required_linux_relay_modules(
                                controller, directory/'manager/pawtalk_manager')):
                        raise ValueError('Restore a verified Manager package with Linux Relay support before changing this installation')
                    bundles.self_test(directory)
                    if not WINDOWS and source.resolve() != (directory/'manager').resolve():
                        release_lock()
                        handoff([sys.executable,'-B','-X','utf8','-I',str(directory/'manager/pawtalkctl'),*(argv if argv is not None else sys.argv[1:])])
                    controller.install(controller.config(),{},source_file(source, 'compose.server.yaml'),'')
                else:
                    config = read_config(args.config) if args.config else wizard(lang,independent_updates=args.new) if sys.stdin.isatty() else None
                    if config is None:
                        raise ValueError('Noninteractive install requires --config')
                    if args.new and not args.config:
                        confirm(text('tui_setup_confirm',lang),False,lang)
                    bootstrap = args.bootstrap_docker
                    if not WINDOWS and not shutil.which('docker') and not bootstrap and sys.stdin.isatty():
                        confirm(text('docker',lang),False,lang)
                        bootstrap = True
                    preflight.check(config,bootstrap,args.no_systemd)
                    keys = json.loads(Path(args.trust or source/'trust.json').read_text())
                    server = manifest(args.server_manifest,'server',keys)
                    manager = manifest(args.manager_manifest,'manager',keys)
                    if server is None or manager is None:
                        raise ValueError('No compatible signed Server/Manager release')
                    directory = bundles.stage(controller.root,manager,keys,args.bundle)
                    if not WINDOWS and source.resolve() != (directory/'manager').resolve():
                        # Hand off to the verified Manager installer, not checkout code.
                        # Python descriptors are close-on-exec, releasing the operation lock.
                        prepared = controller.directory/'bootstrap'
                        write_config(prepared/'config.env',config)
                        save(prepared/'trust.json',keys)
                        atomic(prepared/'server-manifest.json',server['_signed'].encode())
                        atomic(prepared/'manager-manifest.json',manager['_signed'].encode())
                        command = [sys.executable,'-B','-X','utf8','-I',str(directory/'manager/pawtalkctl'),'--root',str(controller.root),'--lang',lang]
                        if args.no_systemd:
                            command.append('--no-systemd')
                        command += ['install','--config',str(prepared/'config.env'),'--trust',str(prepared/'trust.json'),
                                    '--server-manifest',str(prepared/'server-manifest.json'),'--manager-manifest',str(prepared/'manager-manifest.json'),
                                    '--bundle',str(directory/'verified-bundle.tar.gz')]
                        if args.server_bundle:
                            command += ['--server-bundle',str(Path(args.server_bundle).resolve())]
                        release_lock()
                        handoff(command)
                    if WINDOWS:
                        bundles.switch(controller.root,directory)
                    controller.install(config,server,directory/'manager/compose.server.yaml',manager['version'])
                config = controller.config()
                if not (controller.etc/'trust.json').exists():
                    atomic(controller.etc/'trust.json',(directory/'manager/trust.json').read_bytes())
                atomic(controller.root/'opt/pawtalk-manager/launcher',(directory/'manager/launcher').read_bytes(),0o700)
                atomic(controller.root/'usr/local/bin/pawtalkctl',b'#!/bin/sh\nexec /opt/pawtalk-manager/launcher "$@"\n',0o755)
                if not (controller.root/'opt/pawtalk-manager'/('current.json' if WINDOWS else 'current')).exists():
                    bundles.switch(controller.root,directory)
                bundles.install_units(controller.root,directory,config,args.no_systemd)
                state = controller.state()
                print(text('existing' if existing else 'installed',lang))
                if not existing:
                    invitation = controller.runtime.invitation(state,config)
                    if invitation:
                        print(text('invitation',lang))
                        print(invitation['url'])
                    else:
                        print(text('invitation_unavailable',lang))
                print(text('external',lang))
                return 0
            if args.command == 'backup' and args.action == 'list':
                if args.json:
                    print(json.dumps(backup_entries(controller.backups)))
                else:
                    print('\n'.join(p.name for p in sorted(controller.backups.glob('backup-*')) if p.is_dir()))
                return 0
            if args.command == 'backup' and args.action == 'restore':
                confirm(text('restore',lang)+'\n'+text('restore_freshness',lang),args.yes,lang)
                meta,_ = controller.snapshot(args.name or '')
                key_file = args.trust or (controller.etc/'trust.json' if (controller.etc/'trust.json').exists() else source/'trust.json')
                keys = json.loads(Path(key_file).read_text())
                release.verify_snapshot(meta,keys)
                directory = None
                if not controller.state_file.exists() and (not WINDOWS or 'managerSha256' in meta):
                    snapshot = controller.backups/args.name
                    manager = release.verify_historical((snapshot/'manager-manifest.json').read_bytes(),'manager',keys)
                    if manager['version'] != meta['state']['managerVersion']:
                        raise ValueError('Backup Manager version mismatch')
                    directory = bundles.stage(controller.root,manager,keys,snapshot/'manager.tar.gz')
                    if source.resolve() != (directory/'manager').resolve():
                        release_lock()
                        handoff([sys.executable,'-B','-X','utf8','-I',str(directory/'manager/pawtalkctl'),*(argv if argv is not None else sys.argv[1:])])
                if WINDOWS and directory is not None:
                    bundles.switch(controller.root,directory)
                controller.restore(args.name or '')
                if WINDOWS and directory is None:
                    from .native import installed_desktop_version
                    save(controller.state_file,{**controller.state(),'managerVersion':installed_desktop_version()})
                    for action in ['install-manager','start-manager']:
                        if host(action,controller.root).returncode: raise RuntimeError('Windows service setup failed')
                if directory is not None:
                    atomic(controller.etc/'trust.json',(directory/'manager/trust.json').read_bytes())
                    atomic(controller.root/'opt/pawtalk-manager/launcher',(directory/'manager/launcher').read_bytes(),0o700)
                    atomic(controller.root/'usr/local/bin/pawtalkctl',b'#!/bin/sh\nexec /opt/pawtalk-manager/launcher "$@"\n',0o755)
                    bundles.install_units(controller.root,directory,controller.config(),args.no_systemd)
                    bundles.switch(controller.root,directory)
                print(text('changed',lang))
                return 0
            if not controller.state_file.exists():
                raise ValueError('No installed room; run pawtalkctl install')
            if args.command == 'migration':
                if args.approval is not None and args.action != 'activate':
                    raise ValueError('--approval is only accepted for migration activate')
                if args.action == 'prepare':
                    confirm(text('migration_prepare',lang),args.yes,lang)
                    print(json.dumps(controller.prepare_protected_migration()))
                elif args.action == 'activate':
                    confirm(text('migration_activate',lang),args.yes,lang)
                    if args.approval is None:
                        result = controller.activate_protected_migration()
                    else:
                        with args.approval.open('rb') as approval:
                            result = controller.activate_protected_migration(approval=approval)
                    print(json.dumps(result))
                elif args.action == 'rollback':
                    confirm(text('migration_rollback',lang),args.yes,lang)
                    controller.rollback_protected_migration()
                    print(text('changed',lang))
                else:
                    print(json.dumps(controller.migration_status()))
                return 0
            if args.command == 'stop':
                confirm(text('stop',lang),args.yes,lang)
                controller.cancel_relay_reset_community_resume()
                controller.require_no_stranded_relay_reset()
            recovered = False if pending_stop is not None else controller.recover()
            config = controller.config()
            if args.command in ('start','stop'):
                if args.command == 'stop':
                    state = controller.state()
                    snapshot = _linux_stop_snapshot(controller, state, config) if not WINDOWS else None
                    if snapshot is not None:
                        intent = _linux_stop_intent(controller)
                        if intent is None:
                            intent = dict(schema=1, operation=os.urandom(16).hex(), **snapshot)
                            save(_linux_stop_intent_path(controller), intent)
                        elif {key: intent[key] for key in snapshot} != snapshot:
                            raise ValueError('Pending Community stop belongs to a different installation')
                        release_lock()
                    controller.runtime.stop(state,config)
                    if snapshot is not None:
                        with lock(controller.directory/'operation.lock', timeout=10):
                            if (_linux_stop_intent(controller) != intent or
                                    _linux_stop_snapshot(controller, controller.state(), controller.config()) != snapshot):
                                raise ValueError('Community stop installation changed before completion')
                            remove(_linux_stop_intent_path(controller))
                elif not recovered or controller.resume_interrupted_relay_community(explicit=True) is None:
                    controller.runtime.start(controller.state(),config)
                print(text('changed',lang))
                return 0
            keys = json.loads((controller.etc/'trust.json').read_text())
            if args.command == 'periodic':
                if WINDOWS:
                    try:
                        desktop_updates(controller,keys,install=config['PAWTALK_MANAGER_AUTO_UPDATE']=='true')
                    except (OSError,ValueError,RuntimeError):
                        pass # A Manager network failure must not block independent Server maintenance.
                for component in ['manager','server']:
                    if WINDOWS and component == 'manager':
                        continue
                    if config[f'PAWTALK_{component.upper()}_AUTO_UPDATE'] != 'true':
                        continue
                    found = release.discover(component,keys)
                    if found:
                        if component == 'manager':
                            if bundles.activate(controller,found,keys,no_systemd=args.no_systemd):
                                return 0 # Next invocation uses the new controller.
                        else:
                            controller.update_server(found)
                return 0
            if args.command in ('update','manager'):
                component = 'server' if args.command == 'update' else 'manager'
                found = manifest(args.manifest,component,keys)
                if args.action == 'check' and args.details:
                    key = 'version' if component == 'server' else 'managerVersion'
                    state = controller.state()
                    current = state[key]
                    if WINDOWS and component == 'manager':
                        from .native import installed_desktop_version, manager_installer_field
                        current = installed_desktop_version()
                    available = bool(found and (not WINDOWS or found.get('windows' if component == 'server' else manager_installer_field())) and (
                        release.semver(found['version']) > release.semver(current) or
                        (WINDOWS and component == 'server' and state.get('localPackage') and
                         release.semver(found['version']) == release.semver(current))))
                    details = dict(available=available)
                    if available:
                        details.update(version=found['version'],manifest=found['_signed'],digest=found.get('digest'))
                    print(json.dumps(details))
                elif not found:
                    print(text('unchanged',lang))
                elif args.action == 'check':
                    print(json.dumps({component:found['version']}))
                else:
                    changed = controller.update_server(found) if component == 'server' else bundles.activate(controller,found,keys,args.bundle,args.no_systemd)
                    print(text('changed' if changed else 'unchanged',lang))
            elif args.command in ('configure','setup'):
                changes = {}
                for value in (args.values if args.command == 'configure' else []):
                    key,sep,val = value.partition('=')
                    if not sep or key in changes:
                        raise ValueError('Expected distinct PAWTALK_FIELD=value arguments')
                    changes[key] = val
                if args.command == 'setup':
                    changes = wizard(lang,config)
                confirm(text('confirm',lang),args.yes if args.command == 'configure' else False,lang)
                controller.configure(changes)
                current = (controller.root/'opt/pawtalk-manager/versions'/controller.state()['managerVersion']) if WINDOWS else controller.root/'opt/pawtalk-manager/current'
                bundles.install_units(controller.root,current.resolve(),controller.config(),args.no_systemd)
                print(text('changed',lang))
            elif args.command == 'backup' and args.action == 'delete':
                name = args.name or ''
                if not re.fullmatch(r'backup-[a-f0-9]{12}',name):
                    raise ValueError('Invalid backup name')
                confirm(text('tui_delete_confirm',lang).format(name=name),args.yes,lang)
                controller.delete_backup(name)
                print(text('changed',lang))
            elif args.command == 'backup':
                print(controller.create_backup())
            elif args.command == 'logs':
                if WINDOWS:
                    file = controller.root/'var/log/pawtalk/server.log'
                    with file.open('rb') as stream:
                        stream.seek(max(0,file.stat().st_size-65536))
                        output = stream.read().decode(errors='replace')
                else:
                    container = controller.runtime.container(controller.state(),config)['Id']
                    result = subprocess.run(['docker','logs','--tail','100',container],capture_output=True)
                    output = (result.stdout+result.stderr).decode(errors='replace')
                output = re.sub(r'Initial room password[^\n]*','Initial room password: [redacted]',output)
                print(re.sub(r'pawtalk://\S+','[invitation redacted]',output))
            elif args.command == 'uninstall':
                confirm(text('uninstall',lang),args.yes,lang)
                controller.runtime.stop(controller.state(),config)
                if WINDOWS:
                    # Stopping Manager from within its own periodic child would deadlock;
                    # uninstall is an explicit foreground operation.
                    for action in ['stop-manager','uninstall-manager','uninstall-server']:
                        if host(action,controller.root).returncode:
                            raise RuntimeError('Windows service removal failed')
                else:
                    controller.runtime.compose(controller.state(),config,'down')
                if not WINDOWS and not args.no_systemd:
                    run(['systemctl','disable','--now','pawtalk-update.timer','pawtalk-health.timer'])
                print(text('changed',lang))
        return 0
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as error:
        if 'controller' in locals():
            with contextlib.suppress(OSError):
                # Never persist exception text: input/config/HTTP errors can contain secrets.
                save(controller.directory/'last-error.json',dict(command=args.command,category='validation' if isinstance(error,ValueError) else 'execution',at=int(time.time())))
        detail = text('download_error',lang).format(host=error.host,attempts=error.attempts) if isinstance(error,release.DownloadError) else str(error)
        print(text('error',lang)+' '+detail,file=sys.stderr)
        return 1
