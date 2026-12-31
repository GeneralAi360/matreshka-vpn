#!/usr/bin/env python3
"""Conservative local read-only preflight. READY_FOR_REVIEW never authorizes mutation."""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

def evaluate(s):
    blockers=[]
    if s.get("os_id")!="ubuntu" or s.get("version")!="24.04":
        blockers.append("UBUNTU_24_04_REQUIRED")
    if not s.get("root"):
        blockers.append("ROOT_READ_ONLY_REQUIRED")
    if not s.get("ufw_active") or not s.get("ufw_deny_in") or not s.get("ufw_deny_route") or not s.get("ufw_ipv6"):
        blockers.append("ACTIVE_UFW_DUAL_STACK_DENY_REQUIRED")
    if s.get("wg_conf") or s.get("wg_interfaces"):
        blockers.append("EXISTING_WIREGUARD")
    if s.get("other_firewall_or_virtualization"):
        blockers.append("EXISTING_NETWORK_STACK")
    if s.get("nat_or_custom"):
        blockers.append("EXISTING_NAT_OR_CUSTOM_TABLE")
    if not s.get("wan") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}",s["wan"]) or s["wan"] in ("lo","wg0"):
        blockers.append("ONE_WAN_REQUIRED")
    if s.get("probe_error"):
        blockers.append("READ_ONLY_PROBE_FAILED")
    return {"status":"PREFLIGHT_BLOCKED" if blockers else "READY_FOR_REVIEW",
            "blockers":blockers,"wan":s.get("wan") if not blockers else None,
            "deployment_authorized":False,"live_checks":"NOT_RUN",
            "manual_checks":["Owner-confirmed recovery console and independent SSH",
                             "Provider firewall and exact UDP port free",
                             "Review effective rule order, existing networks and client routes",
                             "Review staged diff and rollback before applying"]}

def cmd(argv):
    env=dict(os.environ,LC_ALL="C")
    return subprocess.run(argv,capture_output=True,text=True,env=env,timeout=15)

def collect():
    s={"root":os.name=="posix" and os.geteuid()==0}
    if not s["root"]:
        return s
    try:
        info={}
        for line in Path("/etc/os-release").read_text().splitlines():
            if "=" in line:
                k,v=line.split("=",1);info[k]=v.strip('"')
        s.update(os_id=info.get("ID"),version=info.get("VERSION_ID"))
        result=cmd(["ufw","status","verbose"])
        if result.returncode!=0:
            raise RuntimeError
        status=result.stdout
        s["ufw_active"]="Status: active" in status
        s["ufw_deny_in"]=bool(re.search(r"Default:.*deny \(incoming\)",status))
        s["ufw_deny_route"]=bool(re.search(r"Default:.*deny \(routed\)",status))
        s["ufw_ipv6"]=bool(re.search(r"^\s*IPV6\s*=\s*yes\s*$",Path("/etc/default/ufw").read_text(),re.M|re.I))
        s["wg_conf"]=os.path.lexists("/etc/wireguard/wg0.conf")
        s["wg_interfaces"]=False
        if shutil.which("wg"):
            result=cmd(["wg","show","interfaces"])
            if result.returncode!=0:
                raise RuntimeError
            s["wg_interfaces"]=bool(result.stdout.strip())
        result=cmd(["ip","-j","-d","link","show"])
        if result.returncode!=0:
            raise RuntimeError
        links=json.loads(result.stdout)
        s["wg_interfaces"] = s["wg_interfaces"] or any(l.get("ifname")=="wg0" or l.get("linkinfo",{}).get("info_kind")=="wireguard" for l in links)
        s["other_firewall_or_virtualization"]=any(str(l.get("ifname","")).startswith(("docker","br-","virbr","cni","flannel","tun","tap")) for l in links)
        for service in ("docker.service","containerd.service","libvirtd.service","firewalld.service","nftables.service"):
            r=cmd(["systemctl","is-active",service])
            if r.returncode==0:
                s["other_firewall_or_virtualization"]=True
            elif r.returncode not in (3,4):
                raise RuntimeError
        r=cmd(["ip","-j","-4","route","show","default"])
        if r.returncode!=0:
            raise RuntimeError
        defaults=json.loads(r.stdout)
        s["wan"]=defaults[0].get("dev") if len(defaults)==1 else None
        s["nat_or_custom"]=False
        # Existing effective NAT is also a stop condition, even if files appear clean.
        for binary in ("iptables","ip6tables"):
            nat=cmd([binary,"-t","nat","-S"])
            if nat.returncode!=0:
                raise RuntimeError
            if any(line.startswith(("-A ","-N ")) for line in nat.stdout.splitlines()):
                s["nat_or_custom"]=True
        for path in ("/etc/ufw/before.rules","/etc/ufw/before6.rules"):
            tables=[line.strip() for line in Path(path).read_text().splitlines() if line.strip().startswith("*")]
            if tables != ["*filter"]:
                s["nat_or_custom"]=True
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        s["probe_error"]=True
    return s

def main():
    result=evaluate(collect())
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="READY_FOR_REVIEW" else 2

if __name__=="__main__":
    sys.exit(main())
