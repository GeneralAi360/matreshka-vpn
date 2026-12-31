#!/usr/bin/env python3
"""Full-device desktop launch gate. Never connects VPN or promises application isolation."""
import argparse
import json
import platform
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from vpn_plan import Invalid, public4, require, no_duplicates

CHECK="https://api.ipify.org"
FIELDS={"mode","app_path","expected_ipv4"}

def load_config(path,system=None):
    require(path.stat().st_size<=8192,"Excess config size")
    obj=json.loads(path.read_text(encoding="utf-8"),object_pairs_hook=no_duplicates)
    require(type(obj) is dict and set(obj)==FIELDS,"Unknown or missing fields")
    require(obj["mode"]=="full-device","App-only automatic launch is not authorized")
    require(type(obj["app_path"]) is str and len(obj["app_path"])<4096,"Invalid app path")
    expected=public4(obj["expected_ipv4"])
    p=Path(obj["app_path"]).expanduser()
    require(p.is_absolute() and not p.is_symlink(),"Choose an explicit installed application path")
    p=p.resolve(strict=True)
    system=system or platform.system()
    if system=="Windows":
        require(p.is_file() and p.suffix.lower()==".exe","Select a real installed EXE")
        argv=[str(p)]
    elif system=="Darwin":
        require(p.is_dir() and p.suffix.lower()==".app" and (p/"Contents/Info.plist").is_file(),
                "Select an actual application bundle")
        argv=["/usr/bin/open","-a",str(p)]
    else:
        raise Invalid("Desktop gate supported only Windows/macOS")
    return expected,argv

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*_args,**_kwargs):
        return None

def check_ipv4():
    # Direct HTTPS request from THIS process, never via HTTP(S)_PROXY environment.
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect)
    with opener.open(urllib.request.Request(CHECK,headers={"User-Agent":"Matreshka-VPN-check"}),timeout=8) as r:
        require(r.geturl()==CHECK,"Unexpected check endpoint")
        b=r.read(65)
        require(len(b)<=64,"Unexpected IP check response")
    return public4(b.decode("ascii").strip())

def gate(expected,argv,observed,launch):
    require(observed()==expected,"Exit address mismatch")
    launch(argv)

def main():
    p=argparse.ArgumentParser(description="Verify full-device VPN exit before explicitly launching an installed app")
    p.add_argument("command",choices=["plan","run"]);p.add_argument("--config",type=Path,required=True)
    p.add_argument("--allow-network-check",action="store_true")
    a=p.parse_args()
    try:
        expected,argv=load_config(a.config)
        if a.command=="plan":
            print(json.dumps({"status":"OFFLINE_LAUNCH_PLAN","network_executed":False,"launch_executed":False}))
            return 0
        require(a.allow_network_check,"External HTTPS check requires consent")
        print("Режим A: весь компьютер через VPN. Сначала вручную подключите WireGuard и полностью закройте целевое приложение.")
        print("Подтвердите, что DNS, IPv6, WebRTC, маршруты и тест разрыва пройдены на этом устройстве; приложение не имеет собственного неподтверждённого прокси.")
        print("Сейчас выполнится один HTTPS-запрос к api.ipify.org без proxy env. Он видит IP этого процесса; это не гарантия маршрутов приложения.")
        require(input("Введите ПРОВЕРЕНО для проверки и запуска (иначе отмена): ").strip()=="ПРОВЕРЕНО",
                "No user verification")
        def start(cmd):
            subprocess.Popen(cmd,stdin=subprocess.DEVNULL,shell=False)
        gate(expected,argv,check_ipv4,start)
        print(json.dumps({"status":"APP_LAUNCH_REQUESTED_AFTER_IPV4_MATCH","app_egress_proven":False}))
        return 0
    except (EOFError,KeyboardInterrupt,Invalid,OSError,ValueError,TypeError,UnicodeError,RecursionError,urllib.error.URLError):
        print(json.dumps({"status":"BLOCKED","launch_executed":False}))
        return 2

if __name__=="__main__":
    sys.exit(main())
