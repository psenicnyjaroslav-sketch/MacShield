# MacShield — защита Mac от удалённого взлома

Аналог Windows-программы BuhShield для macOS 13+ на Apple Silicon (M1–M4).
Пользователь — не бухгалтер, обычный человек без технических знаний. Весь интерфейс и все сообщения — **на русском**, простыми словами.

## Состояние на передачу (10.11.2026)

Проект начат в облачной среде на Linux: там можно было собрать и протестировать только ядро, а интерфейс SwiftUI — нет. Дальше работа идёт на Mac.

**Готово и проверено на Linux** (`swift build` + `swift test`, 13 тестов проходят):
- `Sources/MacShieldCore/` — ядро без интерфейса:
  - `Shell.swift` — запуск команд (`SystemRunner`), пакет команд от администратора через `osascript … with administrator privileges` (один запрос пароля на действие), протокол `CommandRunner` для подмены в тестах.
  - `Model.swift` — строки отчёта (`Reporter`, уровни ok/info/warn/bad/head), папки (`Paths`), `MacHost`, JSON, IP-адреса (`IPAddr`), находки (`Finding`, баллы → НИЗКАЯ/СРЕДНЯЯ/ВЫСОКАЯ: <30 / 30–59 / ≥60).
  - `System.swift` — подписи (`codesign`/`spctl`), автозапуск launchd (`LaunchItems`), разбор `lsof`/`netstat`, список программ удалённого доступа (`RemoteTools`).
  - `Audit.swift` — «Проверить Mac» (SIP, Gatekeeper, FileVault, брандмауэр, невидимость, SSH, общий экран, ARD, гость, автовход, пароль после сна, админы, обновления, MDM, профили).
  - `Tools.swift` — процессы (`ps`), поиск программ удалённого доступа, «Кто подключён сейчас».
  - `Harden.swift` — шаги «Включить защиту» (1–6), запись прежних значений (`backup.json`, запоминается один раз), «Отменить изменения».
  - `Quarantine.swift` — разрешения TCC (запись экрана, Универсальный доступ, ввод) через `sqlite3` (нужен «Полный доступ к диску»); обратимый карантин: файлы в `/Library/Application Support/MacShield/Quarantine` (root, 700), журнал `quarantine.json` (root, 644).
  - `Hunt.swift` — «Поиск следов взлома»: автозапуск, процессы, соединения (оболочка с внешним соединением = ВЫСОКАЯ), программы удалённого доступа, разрешения, профили/MDM, `~/.zshrc` и др., `authorized_keys`, cron, новые неподписанные программы за N дней; глубокий режим (пароль) — `sfltool dumpbtm`, cron root, `lsof` всех пользователей.
  - `Evidence.swift` — «Сохранить улики»: `log collect --last Nd`, входы (`log show` sshd/screensharingd/sudo…), `last`, процессы, соединения, автозапуск, профили, расширения → папка + ZIP в `~/Library/Application Support/MacShield/Evidence`.
  - `Notify.swift` — бот MAX (`https://platform-api.max.ru`: `GET /me`, `GET /updates?limit=100&timeout=0`, `POST /messages?chat_id=…` с телом `{"text":…}`, заголовок `Authorization: <токен>` — как в BuhShield), почта через `/usr/bin/curl` (SMTP/SMTPS, пароль в файле настроек 600), секреты — в Связке ключей (Security.framework).
- `Tests/MacShieldCoreTests/ParseTests.swift` — тесты разборщиков и планов сценариев с `FakeRunner`.

**Сделано затем (облачная среда, сборка — через GitHub Actions на macOS):**
- `Monitor.swift` (+ тесты), `CLI.swift` (`--audit/--connections/--hunt/--diagnose/--version`), `HelpText.swift`.
- Приложение SwiftUI `Sources/MacShield/`: `App.swift` (вход, `--monitor`, помощники `UI`, `LogView`), `AppModel.swift`, `MainView.swift` (главное окно, защита, улики, инструкция), `HuntView.swift` (таблица находок, ссылка «Объект» → Finder, меню, карантин), `OtherViews.swift` (удалённый доступ, уведомления, карантин).
- `Resources/Info.plist`, `Resources/AppIcon.png`, `scripts/build_app.sh`, `.github/workflows/build.yml` (тесты, сборка .app/.zip/.dmg, прогон CLI-режимов на настоящей macOS, артефакты).

**Дальше:** сверить по логу `--diagnose` из GitHub Actions форматы вывода команд macOS с разборщиками; проверить окна вживую.

## Как проверять на Mac

- `swift build && swift test` — ядро и тесты; затем `scripts/build_app.sh` и запуск `build/MacShield.app`.
- **Каждую системную команду проверить вживую** (формат вывода мог отличаться от предположенного на Linux): `socketfilterfw --getglobalstate/--getstealthmode`, `launchctl print-disabled system`, `sysadminctl -screenLock status`, `netstat -anv -p tcp`, `lsof -nP -iTCP`, `sfltool dumpbtm`, `profiles list`, `codesign -dv --verbose=2`, `spctl -a -vv -t exec`, `log collect`. Если формат другой — поправить разборщик в `Audit.swift`/`System.swift` и добавить тест с настоящим выводом.
- «Проверить Mac» не должен ничего менять и не просить пароль. Пароль — только «Включить защиту», «Отменить изменения», карантин, глубокий поиск, «Сохранить улики».
- Проверить откат: включить защиту → «Отменить изменения» → настройки как были.
- Проверить, что MacShield не находит **сам себя** (свой процесс, свой LaunchAgent): `Hunter.isOwnApp` — расширить на LaunchAgent `ru.macshield.app.monitor`.

## Уроки из Windows-версии (не повторять ошибок)

- Программа не должна считать угрозой собственные процессы и фоновые задачи (в BuhShield окно программы получало ВЫСОКИЙ риск, и «В карантин» убил бы программу).
- Любая ошибка одного шага не должна обрывать остальные шаги; показывать настоящую причину ошибки, а не «недоступно».
- Антивирусы (в Windows — 360 Total Security) запускали программу в песочнице, и все системные службы «пропадали». На Mac аналог — отсутствие «Полного доступа к диску»: явно сообщать, что именно не проверено и почему.
- Карантин всегда обратимый, с журналом; перед любым изменением — подтверждение пользователя.
- Не трогать системные файлы macOS (защищены SIP) и чужие файлы вне карантина.

## Стиль кода

- Swift 5.9 (tools-version 5.9), macOS 13+. Ядро — только Foundation (+ Security под `#if canImport(Security)`), чтобы тесты шли без интерфейса.
- Команды вызывать по полному пути (`/usr/bin/…`), аргументы — массивом, не строкой; в сценариях для root — экранирование `shq()`.
- Комментарии и тексты — на русском.
