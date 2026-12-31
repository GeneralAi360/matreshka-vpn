#!/usr/bin/env python3
"""Choose execution location and routing mode before setup."""
import argparse
import json
import sys
from pathlib import Path

def app_support(name,os_name):
    name=name.strip().lower()
    if name=="firefox" and os_name in {"windows","macos","linux"}:
        return "SOCKS5_SETTINGS_DOCUMENTED_LIVE_UNVERIFIED"
    if name in {"chrome","google chrome"} and os_name in {"windows","macos","linux"}:
        return "SOCKS5_SETTINGS_DOCUMENTED_CHROME_PROFILE_LIVE_UNVERIFIED"
    if name in {"codex","antigravity","chromium","chrome","google chrome","edge","safari"}:
        return "APP_WIDE_PROXY_UNVERIFIED_USE_FULL_DEVICE_OR_REVIEW_REMOTE"
    return "APP_PROXY_SUPPORT_UNVERIFIED"

def main():
    p=argparse.ArgumentParser(description="Choose local or VPS execution, full-device VPN or separate app proxy")
    p.add_argument("--output",type=Path)
    args=p.parse_args()
    try:
        print("🔹 Сначала определим, где работает программа, чтобы не настраивать лишний VPN.")
        loc=input("❓ Где запускается программа/браузер? L — локально, R — на VPS/Remote SSH, C — оба: ").strip().upper()
        if loc not in {"L","R","C"}:
            raise ValueError
        if loc=="R":
            remote_name=input("❓ Какое точное приложение/браузер и где его удалённый процесс (VS Code Remote SSH, терминал VPS, другое)? ").strip()
            if not remote_name or remote_name==":quit":
                raise ValueError
            print("🖥️ REMOTE. При строгой приватности предпочтительно исполнение AI на VPS; локальный AI должен оставаться закрытым. Программа на VPS обычно уже выходит в сеть с сервера. Не направляйте VPS через собственный WireGuard. Нужна проверка egress именно удалённого процесса.")
            print(json.dumps({"status":"REMOTE_EGRESS_REVIEW","guide":"references/app-proxy.md",
                              "deployment_authorized":False,"network_executed":False}))
            return 0
        if loc=="C":
            print("🖥️ Удалённые процессы проверяются отдельно; далее выбираем настройки локального устройства.")
        os_name=input("❓ ОС локального устройства: windows/macos/linux/android/ios: ").strip().lower()
        if os_name not in {"windows","macos","linux","android","ios"}:
            raise ValueError
        name=input("❓ Точное приложение или браузер (Firefox, Codex, Antigravity, Chrome, другое): ").strip()
        if not name or name==":quit":
            raise ValueError
        print("🌐 A — весь компьютер/телефон через WireGuard. AI закрыт, пока не доказана системная блокировка обхода при обрыве, запуске и перезагрузке.")
        print("🎯 B — отдельный Firefox/Chrome через SSH SOCKS5 (не VPN). Локальный AI не защищён. Не запускайте его; браузер/вход требуют отдельной приёмки.")
        print("🔄 C — нужны оба: настраиваем и проверяем отдельно.")
        choice=input("❓ Введите A, B или C (:quit — выход): ").strip().upper()
        if choice not in {"A","B","C"}:
            raise ValueError
        if choice in {"A","C"}:
            if choice=="C":
                print("💡 Сначала A. После его отдельной приёмки вернитесь в B; при проверке изоляции B выключайте A только после закрытия рабочих приложений.")
            from vpn_wizard import main as wizard_main
            original=sys.argv
            sys.argv=[str(Path(__file__).with_name("vpn_wizard.py"))]
            if args.output:
                sys.argv+=["--output",str(args.output)]
            try:
                return wizard_main()
            finally:
                sys.argv=original
        if args.output:
            print("Для B публичный план WireGuard не применяется; сначала нужен подтверждённый SSH.")
        status=app_support(name,os_name)
        print(json.dumps({"status":status,"deployment_authorized":False,
                          "guide":"references/app-proxy.md","network_executed":False}))
        return 0 if status.startswith("SOCKS5_SETTINGS_DOCUMENTED") else 2
    except (EOFError,KeyboardInterrupt,OSError,ValueError):
        print(json.dumps({"status":"STOPPED","deployment_authorized":False}))
        return 2

if __name__=="__main__":
    sys.exit(main())
