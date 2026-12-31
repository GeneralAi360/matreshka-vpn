# Проверка v0.6 strict privacy — draft
- 140/140 offline tests PASS (122 предыдущих + 18 strict privacy tests). Каждый канал в каждом локальном AI/браузерном состоянии испытан негативным сценарием, APP не разрешает локальный AI, REMOTE требует собственный runtime и отдельный browser guard. Синтетические/неполные evidence блокируются; даже полный self-report не авторизует запуск.
- Старый launch_gate run всегда блокируется; ни реальный внешний запрос, ни subprocess launch не могут быть вызваны через gate. Новый shortcut только plan.
- Добавлен реальный OpenSSH dynamic-forwarding шаг в изолированный Chrome CI с временными ключами, pinned host, отдельным непривилегированным CI-пользователем, при отсутствии prerequisites — NOT_RUN. Итоги нового CI по SHA/логу; это не реальный VPS.
- Добавлена отдельная Linux namespace kill switch лаборатория: фактический kernel tunnel, IPv4/IPv6/UDP, initial disconnected, endpoint drop/reconnect, manual down/remove и direct control. Локально NOT_RUN, CI доказательство только по логу SHA. Production persistence/reboot/sleep не доказаны.
- Реальные OS kill switch, исходные IP/DNS/IPv6/UDP/WebRTC, физические устройства и production AI runtime NOT_RUN: проверка кода и лаборатория не доказывают непрерывную защиту оператора.
- Ранние записи ниже — история прошлых версий, старый автоматический launcher больше не действует.

# Проверка v0.5 — draft
- Offline: 122 теста PASS (113 из v0.4, 9 добавлено Chrome). CLI выбора, план и создание отдельной папки, запреты автозапуска/DevTools флагов.
- Реальный Chrome lab запускается на отдельном CI runner и не использует внешнюю сеть: синтетические HTTP/HTTPS, hostname в SOCKS, прямой контроль и no fallback, восстановление, отдельная CDP localhost сессия. Локально NOT_RUN: нет root/caps для namespace. Итоги CI проверять по SHA/логу.
- Реальные SSH/VPS, внешний IP, DNS, IPv6/WebRTC/UDP, физические Windows/macOS/Linux Chrome, production CDP/Playwright NOT_RUN.

# Проверка v0.4 — draft
- 113/113 offline tests PASS: 93 предыдущих + 20 диагностика/peer/restore/lab gate. Реальные публичные CLI explain и restore-check проверены на synthetic fixture; status без согласия блокируется, live status NOT_RUN.
- Изолированный kernel lab: локально wg/iptables отсутствуют, effective capabilities = 0; exit 2 NOT_RUN без opt-in. Добавлен отдельный workflow на draft-ветке и по ручному запуску на disposable Ubuntu runner; настоящий handshake/NAT/firewall/revoke пока NOT_RUN.
- Источники идей (без копирования кода): [PiVPN](https://docs.pivpn.io/wireguard/) debug/backup, [WireGuard network namespaces](https://www.wireguard.com/netns/), [wg(8)](https://man7.org/linux/man-pages/man8/wg.8.html), [angristan/wireguard-install](https://github.com/angristan/wireguard-install), [wg-easy](https://github.com/wg-easy/wg-easy).
- Реальный VPS, локальные приложения и браузеры не изменены.

# Проверка v0.3 — 31.12.2026 (draft)
- Сохранены 63 локальных теста v0.2; добавлены 30 тестов выбора места исполнения и режима, браузера и capability gating, безопасного SSH, launcher и формирования ярлыка. `PYTHONUTF8=1 python -B -m unittest discover -s tests -v` — 93/93 PASS на Linux Python 3.12.16.
- Два дополнительных регрессионных теста проверяют наличие раздельной инструкции VPS/локальный браузер OAuth и fail-closed теста отдельного профиля Firefox при работающем прямом контрольном браузере. Это проверки документации, не реальная приёмка трафика.
- Реальный OpenSSH `ssh -G` локально разобрал оба кандидата: strict host-key checking, только 127.0.0.1:1080 для dynamic forwarding, отсутствие запуска соединения. Команды SSH `probe` и `proxy` не выполнялись против реальных адресов.
- Проверка режима Firefox SOCKS5 основана на встроенных официальных параметрах; для Codex/Antigravity/Chrome/Edge/Safari режим прокси без дополнительной проверки блокируется. Remote mode не перенастраивает VPS. 
- Launcher: тесты проверили отказ при несовпадении IP, запрещённый APP mode, запрет сети без разрешения, dry-run, quoting/инъекции, отсутствие запуска при генерации. Реальный внешний запрос, VPN подключение, GUI/браузер и ярлыки на физических Windows/macOS НЕ проверялись. Внешний IP одного процесса не доказывает egress приложения и не заменяет приёмку DNS/IPv6/WebRTC.
- SKILL quick_validate — PASS. Реальный Codex app-server skills/list в отдельном git-проекте и новом CODEX_HOME: name=matreshka-vpn, scope=repo, enabled=true. 
- Официальные документы: [OpenSSH](https://man.openbsd.org/ssh), [Firefox proxy](https://firefox-admin-docs.mozilla.org/reference/policies/proxy/), [Codex config](https://developers.openai.com/codex/config-reference), [Antigravity settings](https://antigravity.google/docs/settings/), [Antigravity Remote SSH](https://antigravity.google/docs/ssh/), [Windows shortcuts](https://support.microsoft.com/en-us/accessibility/windows/use-a-screen-reader-to-explore-and-navigate-the-start-menu-in-windows), [Apple aliases](https://support.apple.com/guide/mac-help/create-and-remove-aliases-on-mac-mchlp1046/mac).
- Никакой реальный сервер, приложение или системная настройка пользователя во время проверки не изменены. CI и физические устройства/сервер — отдельная приёмка, не production release.

## История v0.2
# Проверка v0.2 — 31.12.2026

## Выполнено
- Linux, Python 3.12.16: `python -B -m unittest discover -s tests -v` — 63/63 PASS. Старый набор 28 тестов сохранён; добавлено 35 проверок интервью, остановки при отсутствии VPS/консоли, конфликта CIDR, запрета перезаписи, отсутствия эха ошибочного секрета, отдельного IPv4 NAT, изоляции хоста/peer/metadata, IPv6 блокировки, порядка правил, валидации WAN, запрета инъекций и нестандартных UFW-файлов, root-only staging, несовпадающего public key и preflight.
- `python -B scripts/vpn_plan.py plan --config examples/lab.json` — OFFLINE_PLAN_VALID, deployment_authorized=false, live_checks=NOT_RUN.
- Codex skill quick_validate — Skill is valid.
- Реальный Codex CLI 0.172.0-alpha.2, отдельный пустой git-проект и новый CODEX_HOME: app-server `skills/list` обнаружил установленный .agents/skills/matreshka-vpn/SKILL.md: name=matreshka-vpn, scope=repo, enabled=true. Само интервью проверено через CLI с валидными и ошибочными ответами. Ответы ИИ в настоящем VS Code не тестировались.
- Источники: [WireGuard Quick Start](https://www.wireguard.com/quickstart/), [официальные клиенты](https://www.wireguard.com/install/), [Ubuntu UFW](https://documentation.ubuntu.com/server/how-to/security/firewalls/), [Windows WireGuard traffic blocking](https://git.zx2c4.com/wireguard-windows/about/docs/netquirk.md).

## Не выполнено в локальной среде
- wg/wg-quick и iptables-restore отсутствуют; предусмотрена отдельная проверка официальными бинарниками в GitHub Actions на Ubuntu 24.04 без изменения сетевого интерфейса. Итоги CI проверяются по commit SHA.
- Реальное применение на VPS: NOT_RUN. Не проверено: SSH/аварийная консоль владельца, provider firewall, kernel WG transport, UFW reload, forwarding/NAT, DNS/IPv6 and WebRTC leak tests, клиенты на физическом Windows/macOS/Linux/Android/iOS, kill switch, отзыв, reboot, rollback. Статус production НЕ подтверждён.
- Ни один реальный сервер во время разработки/тестов не изменялся. План и кандидаты не дают разрешения на развёртывание.

## Перед следующим этапом
Запустить read-only preflight на отдельно согласованном VPS с проверенной консолью, провести поэтапный rollout с сохранением SSH, затем [приёмку](references/acceptance.md). Нельзя переносить предыдущие результаты локальных тестов на живой сервер.
