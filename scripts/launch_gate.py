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

def check_ipv4():
    # Historical API retained only to reject a pre-guard public request.
    raise Invalid("Strict privacy: external check disabled until manual guard acceptance")

def gate(expected,argv,observed,launch):
    # Neither a stale proof nor a momentary VPN IP check can authorize launch.
    raise Invalid("Strict privacy review required; no automatic network check or launch")

def main():
    p=argparse.ArgumentParser(description="Inspect full-device app config; never launches in strict privacy mode")
    p.add_argument("command",choices=["plan","run"]);p.add_argument("--config",type=Path,required=True)
    p.add_argument("--allow-network-check",action="store_true")
    a=p.parse_args()
    try:
        expected,argv=load_config(a.config)
        if a.command=="plan":
            print(json.dumps({"status":"OFFLINE_LAUNCH_PLAN","network_executed":False,"launch_executed":False}))
            return 0
        # Retain old run command for existing shortcuts; never launch or even
        # contact an external IP checker. A stale v0.3 shortcut must fail closed.
        print(json.dumps({"status":"STRICT_PRIVACY_BLOCKED","launch_executed":False,
                          "launch_authorized":False,"network_executed":False,
                          "guide":"references/privacy.md"}))
        return 2
    except (EOFError,KeyboardInterrupt,Invalid,OSError,ValueError,TypeError,UnicodeError,RecursionError,urllib.error.URLError):
        print(json.dumps({"status":"BLOCKED","launch_executed":False}))
        return 2

if __name__=="__main__":
    sys.exit(main())
