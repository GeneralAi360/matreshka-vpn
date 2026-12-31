#!/usr/bin/env python3
"""Interactive, read-only interview; never connects to or changes a server."""
import argparse
import json
import secrets
import sys
import ipaddress as ip
from pathlib import Path
from vpn_plan import Invalid, parse, plan, public4, network, key, PRIVATE4, ULA, OS

class Stop(Exception):
    pass

def ask(prompt, default=None):
    value = input("❓ " + prompt + (f" [{default}]" if default is not None else "") + ": ").strip()
    if value == ":quit":
        raise Stop("CANCELLED")
    return value if value or default is None else str(default)

def yes(prompt):
    while True:
        value = ask(prompt + " (да/нет)").lower()
        if value in ("да", "yes", "y", "д"):
            return True
        if value in ("нет", "no", "n", "н"):
            return False
        print("⚠️ Ответьте да или нет. :quit — остановить.", file=sys.stderr)

def validate(prompt, func, default=None):
    while True:
        try:
            return func(ask(prompt, default))
        except (Invalid, ValueError, TypeError):
            print("⚠️ Значение не подходит. Повторите; :quit — остановить.", file=sys.stderr)

def integer(value, low, high):
    if not value.isascii() or not value.isdecimal() or len(value)>6 or not low<=int(value)<=high:
        raise Invalid("integer")
    return int(value)

def nets(s):
    values=[str(network(v.strip())) for v in s.split(",") if v.strip()]
    if len(values)>128 or any(network(v).prefixlen==0 for v in values):
        raise Invalid("networks")
    return values

def ipv4_net(s):
    n=network(s)
    if n.version!=4 or n.prefixlen!=24 or not any(n.subnet_of(p) for p in PRIVATE4):
        raise Invalid("network")
    return str(n)

def ipv6_net(s):
    n=network(s)
    if n.version!=6 or n.prefixlen!=64 or not n.subnet_of(ULA):
        raise Invalid("network")
    return str(n)

def nonoverlap(n, existing):
    new=network(n)
    if any(new.version==network(v).version and new.overlaps(network(v)) for v in existing):
        raise Invalid("overlap")
    return n

def dns(s):
    vals=[public4(x.strip()) for x in s.split(",") if x.strip()]
    if len(vals) not in (1,2) or len(set(vals))!=len(vals):
        raise Invalid("dns")
    return vals

def pick_os(s):
    v=s.lower()
    if v not in OS:
        raise Invalid("os")
    return v

def label(s):
    import re
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,31}",s):
        raise Invalid("label")
    return s

def main():
    parser=argparse.ArgumentParser(description="Пошаговый VPN-опрос, без подключения к VPS")
    parser.add_argument("--output",type=Path,help="Необязательный новый файл с публичными параметрами")
    args=parser.parse_args()
    print("🌐 МАТРЁШКА VPN | Весь интернет через свой VPS. :quit — остановить.")
    print("💡 Например, браузер и Codex выходят с адреса VPS при подтверждённых маршрутах.")
    print("⚠️ Не вводите пароли, приватные ключи, QR, токены. Только публичные параметры.")
    try:
        if not yes("Уже есть собственный VPS и работает административный SSH"):
            raise Stop("NEED_VPS_SETUP")
        if not yes("Сервер Ubuntu 24.04 LTS, обычный UFW, без Docker/Kubernetes/других VPN"):
            raise Stop("UNSUPPORTED_SERVER")
        if not yes("Аварийная консоль провайдера реально проверена и есть вторая SSH-сессия"):
            raise Stop("RECOVERY_REQUIRED")
        endpoint=validate("Публичный IPv4 VPS, подтверждённый в кабинете",public4)
        port=validate("Свободный UDP-порт после диагностики",lambda v:integer(v,1024,65535),51820)
        print("🔹 Сверьте маршруты сервера, локальные сети всех устройств и служебные подсети. Default routes не включайте.")
        if not yes("Список сетей сверён по фактическим маршрутам"):
            raise Stop("NETWORK_INVENTORY_REQUIRED")
        existing=validate("Существующие сети CIDR через запятую (пусто, если нет)",nets)
        n4=validate("Непересекающаяся приватная IPv4 /24",lambda v:nonoverlap(ipv4_net(v),existing),"10.72.19.0/24")
        rid=secrets.token_hex(5)
        random_ula=f"fd{rid[:2]}:{rid[2:6]}:{rid[6:]}:1::/64"
        n6=validate("Локальная IPv6 ULA /64",lambda v:nonoverlap(ipv6_net(v),existing),random_ula)
        if not yes("Согласен: в этом профиле весь IPv4 идёт через VPS, IPv6 интернет намеренно блокируется"):
            raise Stop("IPV6_PROFILE_DECLINED")
        resolver=validate("Выбранные публичные DNS IPv4 через запятую",dns)
        print("🔹 Создайте ключи на соответствующих устройствах (references/server.md, references/clients.md).")
        server=validate("Только публичный ключ сервера",key)
        devices=[]
        count=validate("Сколько устройств (1–50; начните с одного)",lambda v:integer(v,1,50),1)
        for i in range(count):
            print(f"🔹 Устройство {i+1}/{count}")
            name=validate("Имя латиницей, без пробелов",label,f"device-{i+1}")
            while name in {d["name"] for d in devices}:
                name=validate("Имя уже занято, выберите другое",label)
            os_name=validate("ОС: windows/macos/linux/android/ios",pick_os)
            pub=validate("Только публичный ключ клиента",key)
            while pub in {server}|{d["public_key"] for d in devices}:
                pub=validate("Ключ уже используется, введите отдельный public key",key)
            devices.append({"name":name,"os":os_name,"slot":i+2,"public_key":pub})
        data={"environment":"operator","endpoint":endpoint,"udp_port":port,
              "tunnel_ipv4":n4,"tunnel_ipv6":n6,"existing_networks":existing,
              "dns_ipv4":resolver,"server_public_key":server,"devices":devices,
              "ipv6_policy":"block-egress","recovery_console":True,"firewall":"ufw"}
        parse(data)
        # Saving is optional and never overwrites an existing file.
        if args.output:
            with args.output.open("x",encoding="utf-8") as fd:
                json.dump(data,fd,ensure_ascii=False,indent=2)
                fd.write("\n")
            print("Сохранены публичные параметры в новом файле. Не публикуйте адрес сервера без необходимости.")
        print(json.dumps(plan(data),ensure_ascii=False,indent=2))
        print("✅ План проверен офлайн. Следующий шаг: проверьте сервер и подготовьте кандидаты по references/server.md. Это НЕ разрешение на применение.")
        return 0
    except Stop as exc:
        print(json.dumps({"status":str(exc),"deployment_authorized":False,"live_checks":"NOT_RUN"}))
        return 2
    except (EOFError,KeyboardInterrupt,Invalid,OSError):
        print(json.dumps({"status":"STOPPED","deployment_authorized":False,"live_checks":"NOT_RUN"}))
        return 2

if __name__=="__main__":
    sys.exit(main())
