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
