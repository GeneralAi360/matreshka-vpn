#!/usr/bin/env python3
"""Generate scoped UFW rule candidates. Does not touch live firewall, SSH or sysctl."""
import argparse
import hashlib
import ipaddress as ip
import json
import re
import sys
from pathlib import Path
from vpn_plan import Invalid, require, parse, no_duplicates

WG="wg0"
MARK="# BEGIN MATRESHKA VPN"
DENIED=tuple(map(ip.ip_network,[
    "0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8",
    "169.254.0.0/16","172.16.0.0/12","192.0.0.0/24","192.0.2.0/24",
    "192.168.0.0/16","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24",
    "224.0.0.0/4","240.0.0.0/4"]))

def insert_rules(original, prefix, additions):
    require(type(original) is str and 0<len(original)<1024*1024,"Unexpected UFW file size")
    require(MARK not in original,"Managed marker exists; stop")
    lines=original.splitlines()
    tables=[line.strip() for line in lines if line.strip().startswith("*")]
    require(tables == ["*filter"] and lines.count("*filter")==1,"Existing NAT/custom table or noncanonical filter; manual review required")
    require(sum(line.strip()=="COMMIT" for line in lines)==1,"Unexpected COMMIT count")
    chains=(f"{prefix}-input",f"{prefix}-forward")
    start=next(i for i,line in enumerate(lines) if line.strip()=="*filter")
    end=next(i for i,line in enumerate(lines) if line.strip()=="COMMIT")
    first_rule=None
    for i in range(start+1,end):
        if lines[i].lstrip().startswith(("-A ","-I ")):
            first_rule=i
            break
    require(first_rule is not None,"Unexpected empty UFW filter")
    require(all(not line.strip() or line.lstrip().startswith(("#",":","-A ")) for line in lines[start+1:end]),
            "Non-append command in UFW filter; manual review required")
    for chain in chains:
        require(any(line.startswith(":"+chain+" ") for line in lines[start+1:first_rule]),
                "Required UFW chain missing")
    require(not any(line.lstrip().startswith(":") for line in lines[first_rule:end]),"Nonstandard chain order")
    return "\n".join(lines[:first_rule]+[MARK]+additions+["# END MATRESHKA VPN"]+lines[first_rule:])+"\n"

def generate(data,wan,before,before6):
    endpoint,n4,n6,_,_,_=parse(data)
    require(type(wan) is str and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}",wan))
            and wan not in {"lo",WG},"Invalid WAN interface")
    internal=[ip.ip_network(v) for v in data["existing_networks"] if ip.ip_network(v).version==4]
    blocked=list(ip.collapse_addresses(list(DENIED)+internal+[n4]))
    v4=[f"-A ufw-before-input -i {WG} -j DROP",
        f"-A ufw-before-input -i {wan} -p udp --dport {data['udp_port']} -j ACCEPT"]
    v4 += [f"-A ufw-before-forward -i {WG} -d {n} -j DROP" for n in blocked]
    v4 += [f"-A ufw-before-forward -i {WG} -o {wan} -s {n4} -j ACCEPT",
           f"-A ufw-before-forward -i {WG} -j DROP",
           f"-A ufw-before-forward -i {wan} -o {WG} -d {n4} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
           f"-A ufw-before-forward -o {WG} -j DROP"]
    v6=[f"-A ufw6-before-input -i {WG} -j DROP",
        f"-A ufw6-before-forward -i {WG} -j DROP",
        f"-A ufw6-before-forward -o {WG} -j DROP"]
    rules4=insert_rules(before,"ufw-before",v4)
    rules6=insert_rules(before6,"ufw6-before",v6)
    nat=f"*nat\n:POSTROUTING ACCEPT [0:0]\n-A POSTROUTING -s {n4} -o {wan} -j MASQUERADE\nCOMMIT\n"
    # The original header remains intact; insert NAT immediately before *filter.
    rules4=rules4.replace("*filter\n",nat+"*filter\n",1)
    return {"before.rules":rules4,"before6.rules":rules6}

def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()

def main():
    p=argparse.ArgumentParser(description="Build UFW candidates; no live mutation")
    for name in ["config","before4","before6","output"]:
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--wan",required=True)
    args=p.parse_args()
    try:
        require(args.config.stat().st_size<=65536,"Config too large")
        data=json.loads(args.config.read_text(),object_pairs_hook=no_duplicates)
        before=args.before4.read_text()
        before6=args.before6.read_text()
        candidates=generate(data,args.wan,before,before6)
        # Exclusive fresh directory, no writing to the live /etc/ufw directory.
        args.output.mkdir(mode=0o700,parents=False,exist_ok=False)
        for name,contents in candidates.items():
            with (args.output/name).open("x",encoding="utf-8") as out:
                out.write(contents)
        report={"status":"CANDIDATES_ONLY","deployment_authorized":False,
                "live_checks":"NOT_RUN","original_sha256":{"before.rules":sha(before),"before6.rules":sha(before6)},
                "candidate_sha256":{k:sha(v) for k,v in candidates.items()}}
        with (args.output/"manifest.json").open("x",encoding="utf-8") as out:
            json.dump(report,out,indent=2);out.write("\n")
        print(json.dumps(report,indent=2))
        return 0
    except (Invalid,OSError,ValueError,TypeError,UnicodeError,RecursionError,StopIteration):
        print(json.dumps({"status":"BLOCKED","deployment_authorized":False,"live_checks":"NOT_RUN"}))
        return 2

if __name__=="__main__":
    sys.exit(main())
