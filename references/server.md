# Ubuntu 24.04: подготовка и установочный сценарий
**Версия 0.2:** основная последовательность A–F ниже. Пункты 1–2 содержат предпосылки и создание ключа, 4 — отзыв. Не смешивайте прежние ручные команды firewall с автоматической подготовкой кандидатов.
Источники: [WireGuard Quick Start](https://www.wireguard.com/quickstart/), [Ubuntu Server Firewall](https://documentation.ubuntu.com/server/how-to/security/firewalls/), [Ubuntu Netfilter](https://documentation.ubuntu.com/security/security-features/network/firewall/).
Поддерживается только проверенный вручную UFW-профиль. Если firewall выключен/другой, есть Docker, Kubernetes, libvirt, существующие VPN, дополнительные политики provider firewall или изменённые маршруты — STOP, подготовь отдельный план; не переключай хост на другой firewall.

## 1. Только чтение
После подтверждения владельца: проверить идентичность машины через ранее закреплённый SSH host key и рабочую аварийную консоль; открыть вторую независимую SSH-сессию. На сервере:
```sh
cat /etc/os-release
ip -br address
ip -4 route show
ip -6 route show
sudo ss -lun
sudo ufw status verbose
sudo ufw status numbered
sudo sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding
sudo iptables -S
sudo iptables -t nat -S
sudo ip6tables -S
sudo nft list tables
systemctl is-active docker nftables firewalld
```
Не выводить секреты из /etc/wireguard. Проверить отсутствие активного интерфейса/службы wg0 и файла /etc/wireguard/wg0.conf, убедиться что исходные IP-подсети не пересекаются с LAN клиента. Проверить фактический WAN-интерфейс и ограничение доступа к службам хоста. Не доверять имени eth0 без вывода маршрута.

## 2. Согласованная установка
Запиши состояние firewall, пакетной базы, правил, sysctl и provider firewall в закрытый журнал владельца. Создай приватную резервную копию /etc/ufw/before.rules и любых файлов, затрагиваемых настройкой. До мутации согласуй конкретный возврат и проверенную консоль; резервная копия сама по себе не rollback. Отдельно подтвердить изменения firewall и порта.
На сервере после согласия:
```sh
sudo apt update
sudo apt install wireguard-tools
```
Сначала проверить поддержку WireGuard ядром; при отсутствии модуля остановиться и согласовать подход. Не скачивать установщики с непроверенных URL.
Создать серверный ключ на сервере, не печатая приватный:
```sh
sudo install -d -m 700 /etc/wireguard
sudo sh -c 'umask 077; set -C; wg genkey > /etc/wireguard/matreshka-server.key'
sudo sh -c 'wg pubkey < /etc/wireguard/matreshka-server.key'
```
Последняя команда показывает лишь открытый ключ. Если файл уже существовал, STOP и проверить владельца и происхождение, не перегенерировать. В конфиге wg0.conf (root:root 0600, создать без перезаписи) вручную на сервере заменить маркер PRIVATE_KEY_REQUIRED содержимым файла ключа, не выводя его в консоль/чат и не вставляя в shell history. Для автоматизации можно использовать безопасный локальный редактор или root-only скрипт, который не печатает файл. Не активировать шаблон с маркером. Не применять PostUp/PostDown команды из неизвестных профилей. SaveConfig не включать.

## 3. UFW: точный план, не универсальный скрипт
Проверить, что default incoming и routed deny, IPv6 UFW активен, никакие ранее разрешающие правила не открывают доступ с wg0 на хост или приватные сети; проверить и provider firewall. Если это не выполняется — остановиться. Открыть только UDP выбранного порта на нужном WAN-интерфейсе, оставить SSH как был. Запретить вход с wg0 к службам сервера и маршрутизацию в приватные/служебные сети (включая LAN, 169.254/16 и metadata, loopback, CGNAT 100.64/10, multicast и любые дополнительные фактические internal/служебные подсети); запреты должны стоять перед разрешением. Запретить peer-to-peer и IPv6 routing с wg0; проверить эффективные правила IPv4 и IPv6, не просто текст UFW. IPv4 forwarding разрешить только после того, как firewall для маршрутизации построен и проверен; не изменять глобальный IPv6 forwarding. Разрешить forwarding IPv4 лишь с tunnel_ipv4 через wg0 на WAN к публичным адресам, обратный established/related; не разрешать весь FORWARD. Правила должны быть привязаны к интерфейсам и подсети; применить через существующий UFW механизм. Не использовать независимый nftables firewall одновременно с UFW.
Для NAT проверь существующие секции *nat в /etc/ufw/before.rules; если есть — STOP до ручного согласования merge. Если нет, добавить одну секцию перед *filter, сохранив остальные правила:
```
*nat
:POSTROUTING ACCEPT [0:0]
-A POSTROUTING -s <TUNNEL_IPV4_CIDR> -o <WAN_INTERFACE> -j MASQUERADE
COMMIT
```
Не использовать эти placeholders буквально. Проверить candidate синтаксисом iptables-restore --test (без установки правил) по фактическому файлу, затем согласованный reload. Перед reload иметь аварийную консоль, исходную SSH-сессию и подготовленный точный возврат; после reload немедленно открыть новую SSH-сессию с отключённым multiplex, проверить sudo, правила и SSH. Проверить, что UDP-порт разрешён на WAN у провайдера. Убедиться, что ни один TCP-порт VPN не открыт. Проверить UDP listen после запуска. 
Зафиксировать отдельный sysctl-файл matreshka-vpn только с net.ipv4.ip_forward=1, если это не конфликтует с существующей политикой; сохранить исходное значение; изменение применяется только по подтверждению. Не активировать до готовности фильтрации.
```sh
sudo systemctl start wg-quick@wg0
sudo wg show wg0 public-key
sudo wg show wg0 listen-port
sudo wg show wg0 peers
sudo wg show wg0 latest-handshakes
sudo wg show wg0 transfer
```
Лишь после реального клиентского теста и сохранения нового SSH: `sudo systemctl enable wg-quick@wg0`. Перезапуск и проверку после reboot проводить в согласованное окно.
  
## 4. Возврат / отзыв
Немедленно при проблеме: отключить новый клиентский туннель; с неизменённого SSH/консоли остановить только wg-quick@wg0, отключить автозапуск если его включали, вернуть только затронутые правила и sysctl по снимку, подтвердить восстановление SSH, сайта и прежних правил. Не запускать ufw reset или flush ruleset и не удалять все VPN-пакеты. Если на хосте уже другие изменения, не перезаписывать старую резервную копию вслепую: сопоставить diff.
Отзыв устройства: снять конкретный peer из активного интерфейса `sudo wg set wg0 peer <PUBLIC_KEY> remove` и удалить только его блок из постоянного конфига с резервной копией, чтобы перезапуск не вернул доступ. Согласованное изменение, проверка, что старый ключ не подключается, остальные работают. Не выводить приватные ключи из конфига.

## v0.2: исполняемые помощники и последовательность применения
Этот путь заменяет ручное конструирование UFW-правил из п.3. Не смешивай оба подхода. Профиль ограничен новой сетью на обычной Ubuntu 24.04. Не устанавливай эту версию на чужой VPN или сервер, на котором активны Docker, firewall стороннего управления, сложный NAT, дополнительные WAN-маршруты. Если сервер использует такие сервисы, не отключай их: используй отдельный согласованный VPS или индивидуальный проект.

### A. Диагностика (только чтение)
После согласия на конкретное SSH-подключение, из папки навыка на этом VPS:
```sh
sudo python3 scripts/server_check.py
```
Скрипт проверяет поддерживаемую ОС, root для read-only диагностики, активный UFW, deny incoming/routed, IPv6 UFW, единственный WAN, отсутствие некоторых конфликтов. Не заменяет ручной аудит эффективных таблиц, занятости UDP, provider firewall и проверку восстановления SSH из п.1. При PREFLIGHT_BLOCKED не изменяй хост и не открывай порт. Перед продолжением установи фактическое имя WAN из вывода, проверь адрес в кабинете, выдели сети по клиентским и серверным маршрутам. Подтверди консоль и вторую SSH.

### B. Публичный план / ключ
По отдельному согласию на пакеты и новые ключи используй п.2. Серверный public key получи через `wg pubkey` на VPS, клиентский из официального приложения. Пользователь может пройти `python3 scripts/vpn_wizard.py --output vpn-public.local.json` локально. Не передавай приватные ключи через SCP, chat, clipboard sync или git. Передать на сервер можно только публичный JSON и проверенный код навыка; SCP/SSH — только на подтверждённый адрес и host key.

### C. Подготовка кандидатов на VPS, без изменения firewall
Убедись, что файлы не symlink, реальные директории принадлежат root и нет одновременно другого администратора, изменяющего эти настройки. Выдели отдельную staging-директорию (с согласия); команды из папки доверенной версии навыка. `PLAN` — фактический локальный путь публичного JSON на VPS; `WAN` — подтверждённый интерфейс, а не пример. Укажи оба перед выполнением.
```sh
STAGE="$(sudo mktemp -d /root/matreshka-vpn-stage.XXXXXX)"
sudo cp -a /etc/ufw/before.rules "$STAGE/original-before.rules"
sudo cp -a /etc/ufw/before6.rules "$STAGE/original-before6.rules"
sudo python3 scripts/ufw_candidate.py --config "$PLAN" --before4 "$STAGE/original-before.rules" --before6 "$STAGE/original-before6.rules" --wan "$WAN" --output "$STAGE/ufw"
sudo python3 scripts/server_config.py --config "$PLAN" --key-file /etc/wireguard/matreshka-server.key --output "$STAGE/wg0.conf" --confirm STAGE-CONFIG
sudo stat -c '%a %U' "$STAGE/wg0.conf"
sudo diff -u "$STAGE/original-before.rules" "$STAGE/ufw/before.rules"
sudo diff -u "$STAGE/original-before6.rules" "$STAGE/ufw/before6.rules"
sudo sh -c 'iptables-restore --test < "$1"' sh "$STAGE/ufw/before.rules"
sudo sh -c 'ip6tables-restore --test < "$1"' sh "$STAGE/ufw/before6.rules"
sudo wg-quick strip "$STAGE/wg0.conf" >/dev/null
sudo sysctl -n net.ipv4.ip_forward
```
Diff exit 1 ожидаем при различиях; exit >1 — ошибка. `wg-quick strip` только проверка чтения шаблона, не полная проверка ядром. Не показывай или diff приватный wg0.conf. Убедись, что вывод stat — 600 root. Сохрани исходное значение IPv4 forwarding и исходные владельцев/режимы файлов. Кандидаты вставляют управляемый блок в начало UFW before-цепочек; IPv4 входящий UDP разрешён лишь на выбранном WAN, затем изоляция VPN-хоста, NAT только для выделенной сети, IPv6 вход/forward с VPN заблокирован. Убедись, что применено к выбранному interface/port/subnet, исходные правила сохранились. Если уже есть секция NAT, нестандартные chains/ordering, mismatch, тест не прошёл — STOP.

### D. По отдельному подтверждению владельца: применить firewall
Предварительно согласуй действия возврата (E) и сохраняй доступ из второй SSH и аварийной консоли. Сначала убедись, что исходные UFW-файлы не изменились:
```sh
sudo cmp /etc/ufw/before.rules "$STAGE/original-before.rules"
sudo cmp /etc/ufw/before6.rules "$STAGE/original-before6.rules"
```
Только при двух exit 0, отсутствии конкурирующих изменений, подтверждении root-owned regular files:
```sh
sudo cp "$STAGE/ufw/before.rules" /etc/ufw/before.rules
sudo cp "$STAGE/ufw/before6.rules" /etc/ufw/before6.rules
sudo ufw reload
```
При падении любой команды сразу E. Проверь эффективные правила IPv4/IPv6 и новый независимый SSH с sudo (не через старый multiplex). Если провайдер использует отдельный firewall, с согласия добавь только UDP на точный порт; не трогай TCP 22 или существующие разрешения.

### E. Откат при любой проблеме
С проверенной консоли/SSH останови только новый VPN, если запущен, и отключи только введённый нами автозапуск:
```sh
sudo systemctl stop wg-quick@wg0
sudo systemctl disable wg-quick@wg0
```
Если новая wg0 конфигурация создана именно в этой операции, сначала убедись, что её хеш соответствует staging, затем убери её из live пути в закрытую staging-директорию. Не печатай. Верни исходное forwarding только если мы его меняли; удалить только созданный нами `/etc/sysctl.d/99-matreshka-vpn.conf` после сверки. Восстанови UFW после проверки, что текущие файлы — именно подготовленные кандидаты (если есть новые правки, восстанови управляемый блок точечно с отдельным diff):
```sh
sudo cmp /etc/ufw/before.rules "$STAGE/ufw/before.rules"
sudo cmp /etc/ufw/before6.rules "$STAGE/ufw/before6.rules"
```
Если оба совпадают:
```sh
sudo cp -a "$STAGE/original-before.rules" /etc/ufw/before.rules
sudo cp -a "$STAGE/original-before6.rules" /etc/ufw/before6.rules
sudo ufw reload
```
При частичном применении сравни каждый затронутый файл отдельно; не перезаписывай новый/чужой файл. Отзови созданное разрешение UDP в provider firewall, только если оно добавлено в этой операции. Верни рабочий SSH и прежние сервисы; зафиксируй статус. Не сбрасывай UFW и не удаляй пакеты вслепую.

### F. По новому согласию: forwarding, конфиг и старт
Лишь после D и проверки SSH, если нет конфликтующего sysctl-файла и согласовано исходное значение. Убедись, что `/etc/wireguard/wg0.conf` ещё не существует. Создай конфиг без перезаписи, не передавая секрет как аргумент:
```sh
sudo sh -c 'umask 077; set -C; cat "$1" > /etc/wireguard/wg0.conf' sh "$STAGE/wg0.conf"
sudo sh -c 'set -C; printf "%s\n" net.ipv4.ip_forward=1 > /etc/sysctl.d/99-matreshka-vpn.conf'
sudo sysctl -w net.ipv4.ip_forward=1
sudo systemctl start wg-quick@wg0
sudo wg show wg0 public-key
sudo wg show wg0 listen-port
sudo wg show wg0 latest-handshakes
sudo wg show wg0 transfer
```
Если файлы уже существуют или любая команда падает — STOP/E. Проверь listener UDP и peer по п.3; затем подсоедини один клиент и проверь весь [acceptance](acceptance.md). До завершения не включай автозапуск. После PASS у владельца спроси подтверждение на `sudo systemctl enable wg-quick@wg0`, а reboot только в согласованное окно. 
