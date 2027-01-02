#!/usr/bin/env python3
"""Prepare a separate Chrome SOCKS profile, never launch Chrome or contact the network."""
import argparse
import json
import os
import sys
import uuid
from pathlib import Path
from vpn_plan import Invalid, require

def flags(profile, port):
    require(type(port) is int and 1024<=port<=65535,"Invalid port")
    require(profile.is_absolute(),"Absolute profile directory required")
    return [
        "--user-data-dir="+str(profile),
        f"--proxy-server=socks5://127.0.0.1:{port}",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
        "--proxy-bypass-list=<-loopback>",
        "--disable-extensions","--disable-sync","--disable-quic",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--no-first-run","--no-default-browser-check",
        "about:blank",
    ]

def make_plan(chrome,parent,port,prepare=False):
    require(chrome.is_absolute() and chrome.is_file(),"Select installed executable")
    require(chrome.name.lower() in {"google chrome","chrome.exe","google-chrome","google-chrome-stable","chromium","chromium-browser","chrome"},"Unsupported browser executable")
    require(parent.is_absolute() and parent.is_dir() and parent.resolve()==parent and not parent.is_symlink(),"Use existing absolute nonsymlink parent")
    require(not any(c in str(chrome)+str(parent) for c in ("\x00","\n","\r")),"Invalid path")
    require(type(port) is int and 1024<=port<=65535,"Invalid port")
    require(not any(part.lower() in {"startup","launchagents","autostart"} for part in parent.parts),"No autostart directory")
    profile=parent/("matreshka-chrome-"+uuid.uuid4().hex)
    require(not profile.exists(),"Profile exists")
    if prepare:
        profile.mkdir(mode=0o700,exist_ok=False)
    return {"status":"PROFILE_CREATED_NOT_LAUNCHED" if prepare else "CHROME_PLAN_ONLY",
            "profile":str(profile),"argv":[str(chrome)]+flags(profile,port),
            "network_executed":False,"launch_executed":False,"deployment_authorized":False,
            "live_acceptance":"NOT_RUN","note":"Use a dedicated test profile; B covers verified browser TCP URLs only, not all process traffic."}

def main():
    p=argparse.ArgumentParser(description="Create a new empty Chrome profile only; never launch")
    p.add_argument("operation",choices=["plan","prepare"])
    p.add_argument("--chrome",required=True,type=Path)
    p.add_argument("--parent",required=True,type=Path)
    p.add_argument("--port",default=1080,type=int)
    p.add_argument("--confirm")
    a=p.parse_args()
    try:
        require(a.operation=="plan" or a.confirm=="CREATE-CHROME-PROFILE","Explicit creation confirmation required")
        out=make_plan(a.chrome,a.parent,a.port,a.operation=="prepare")
        print(json.dumps(out,ensure_ascii=False,indent=2));return 0
    except (Invalid,OSError,ValueError,TypeError,RecursionError):
        print(json.dumps({"status":"BLOCKED","network_executed":False,"launch_executed":False,"deployment_authorized":False}));return 2
if __name__=="__main__":sys.exit(main())
