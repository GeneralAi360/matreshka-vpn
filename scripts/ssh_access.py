#!/usr/bin/env python3
"""Pinned, read-only SSH probe or foreground loopback SOCKS5. No deployment."""
import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from vpn_plan import Invalid, public4, require

def safe_path(path):
    p=Path(path).expanduser()
    require(not p.is_symlink() and p.is_file(),"Required dedicated file missing")
    value=p.resolve().as_posix()
    require(not any(c in value for c in ('"','\n','\r','%','\x00')),"Unsupported path characters")
    return value

def portnum(value):
    require(type(value) is int and 1<=value<=65535,"Invalid port")
    return value

def build(ip,user,port,identity,known_hosts,operation,local_port=1080,ssh="ssh"):
    ip=public4(ip)
    require(type(user) is str and bool(re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}",user)),"Invalid SSH user")
    require(user!="root","Use separate administrative or restricted proxy account")
    portnum(port)
    identity=safe_path(identity);known_hosts=safe_path(known_hosts)
    require(Path(known_hosts).stat().st_size>0,"Empty pinned known_hosts")
    args=[ssh,"-F","none","-o","StrictHostKeyChecking=yes",
          "-o",f'UserKnownHostsFile="{known_hosts}"',"-o","GlobalKnownHostsFile=none",
          "-o","UpdateHostKeys=no","-o","VerifyHostKeyDNS=no","-o","BatchMode=yes",
          "-o","PasswordAuthentication=no","-o","KbdInteractiveAuthentication=no",
          "-o","PreferredAuthentications=publickey","-o","IdentitiesOnly=yes",
          "-o","ControlMaster=no","-o","ControlPath=none","-o","ControlPersist=no",
          "-o","ProxyCommand=none","-o","ProxyJump=none","-o","ForwardAgent=no",
          "-o","ForwardX11=no","-o","PermitLocalCommand=no","-o","GatewayPorts=no","-o","EscapeChar=none",
          "-o","ConnectTimeout=10","-p",str(port),"-i",identity]
    if operation=="probe":
        return args+["-o","ClearAllForwardings=yes","-T",f"{user}@{ip}","true"]
    require(operation=="proxy","Unknown operation")
    require(type(local_port) is int and 1024<=local_port<=65535,"Invalid local port")
    return args+["-o","ClearAllForwardings=no","-o","ExitOnForwardFailure=yes",
                 "-o","ServerAliveInterval=15","-o","ServerAliveCountMax=2",
                 "-N","-T","-D",f"127.0.0.1:{local_port}",f"{user}@{ip}"]

def main():
    p=argparse.ArgumentParser(description="Pinned SSH; only explicit probe or loopback SOCKS5")
    p.add_argument("command",choices=["plan","probe","proxy"])
    p.add_argument("--ip",required=True);p.add_argument("--user",required=True)
    p.add_argument("--port",type=int,default=22)
    p.add_argument("--identity",type=Path,required=True)
    p.add_argument("--known-hosts",type=Path,required=True)
    p.add_argument("--local-port",type=int,default=1080)
    p.add_argument("--operation",choices=["probe","proxy"],default="probe",help="For offline plan")
    p.add_argument("--confirm",choices=["READ-SSH","START-LOOPBACK-PROXY"])
    a=p.parse_args()
    try:
        operation=a.operation if a.command=="plan" else a.command
        binary=shutil.which("ssh")
        require(binary is not None,"Official OpenSSH client not installed")
        argv=build(a.ip,a.user,a.port,a.identity,a.known_hosts,operation,a.local_port,binary)
        if a.command=="plan":
            print(json.dumps({"status":"OFFLINE_SSH_PLAN","operation":operation,
                              "listener":f"127.0.0.1:{a.local_port}" if operation=="proxy" else None,
                              "network_executed":False,"deployment_authorized":False}))
            return 0
        require(a.confirm==("READ-SSH" if operation=="probe" else "START-LOOPBACK-PROXY"),
                "Explicit owner confirmation required")
        if operation=="probe":
            r=subprocess.run(argv,stdin=subprocess.DEVNULL,capture_output=True,timeout=15,check=False)
            print(json.dumps({"status":"SSH_READ_ONLY_OK" if r.returncode==0 else "SSH_BLOCKED",
                              "deployment_authorized":False}))
            return 0 if r.returncode==0 else 2
        print("SOCKS5 only, foreground. Starting SSH; this is NOT VPN or proof of app isolation.")
        print("Stop with Ctrl+C. Do not close the terminal until finished. No password is accepted here.",flush=True)
        r=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False)
        print(json.dumps({"status":"PROXY_STOPPED" if r.returncode==0 else "PROXY_BLOCKED",
                          "deployment_authorized":False}))
        return 0 if r.returncode==0 else 2
    except KeyboardInterrupt:
        print(json.dumps({"status":"STOPPED","deployment_authorized":False}))
        return 2
    except (Invalid,OSError,ValueError,TypeError,subprocess.SubprocessError):
        print(json.dumps({"status":"BLOCKED","deployment_authorized":False}))
        return 2

if __name__=="__main__":
    sys.exit(main())
