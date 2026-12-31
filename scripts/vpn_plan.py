#!/usr/bin/env python3
"""Pure, offline WireGuard plan generator. Never writes files or calls network."""
import argparse
import base64
import binascii
import ipaddress as ip
import json
import re
import sys
from pathlib import Path

class Invalid(ValueError):
    pass

KEYS = {"environment","endpoint","udp_port","tunnel_ipv4","tunnel_ipv6",
        "existing_networks","dns_ipv4","server_public_key","devices",
        "ipv6_policy","recovery_console","firewall"}
DEVICE_KEYS = {"name","os","slot","public_key"}
PRIVATE4 = tuple(map(ip.ip_network, ["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]))
DOC4 = tuple(map(ip.ip_network, ["192.0.2.0/24","198.51.100.0/24","203.0.113.0/24"]))
ULA = ip.ip_network("fd00::/8")
OS = {"windows","macos","linux","android","ios"}

def require(ok, msg):
    if not ok:
        raise Invalid(msg)

def exact(obj, fields):
    require(type(obj) is dict and set(obj) == fields, "Unexpected or missing fields")

def countint(v, lo, hi):
    return type(v) is int and lo <= v <= hi

def public4(s, synthetic=False):
    require(type(s) is str and len(s) <= 15, "Invalid IPv4")
    try:
        addr = ip.IPv4Address(s)
    except ValueError:
        raise Invalid("Invalid IPv4") from None
    require((addr.is_global and not addr.is_multicast and not addr.is_reserved)
            or (synthetic and any(addr in n for n in DOC4)), "Endpoint/DNS must be public IPv4")
    return str(addr)

def network(s):
    require(type(s) is str and len(s) <= 64, "Invalid network")
    try:
        return ip.ip_network(s, strict=True)
    except ValueError:
        raise Invalid("Invalid network") from None

def key(s):
    require(type(s) is str and len(s) == 44, "Invalid public-key format")
    try:
        raw = base64.b64decode(s, validate=True)
    except (ValueError, binascii.Error):
        raise Invalid("Invalid public-key format") from None
    require(len(raw) == 32 and any(raw) and base64.b64encode(raw).decode() == s,
            "Invalid public-key format")
    return s

def parse(data):
    exact(data, KEYS)
    require(data["environment"] in ("synthetic","operator"), "Invalid environment")
    require(data["firewall"] == "ufw", "Unsupported firewall profile")
    require(data["ipv6_policy"] == "block-egress", "Unsupported IPv6 policy")
    require(data["recovery_console"] is True, "Recovery console must be confirmed")
    syn = data["environment"] == "synthetic"
    endpoint = public4(data["endpoint"], syn)
    require(countint(data["udp_port"],1024,65535),"Invalid UDP port")
    n4, n6 = network(data["tunnel_ipv4"]), network(data["tunnel_ipv6"])
    require(n4.version == 4 and n4.prefixlen == 24 and any(n4.subnet_of(n) for n in PRIVATE4),
            "Tunnel IPv4 must be RFC1918 /24")
    require(n6.version == 6 and n6.prefixlen == 64 and n6.subnet_of(ULA),
            "Tunnel IPv6 must be locally assigned ULA /64")
    require(type(data["existing_networks"]) is list and len(data["existing_networks"]) <= 128,
            "Invalid existing-network list")
    for value in data["existing_networks"]:
        other = network(value)
        require(other.prefixlen > 0,"Do not include default routes")
        for n in (n4,n6):
            require(n.version != other.version or not n.overlaps(other), "Tunnel overlaps existing network")
    require(type(data["dns_ipv4"]) is list and 1 <= len(data["dns_ipv4"]) <= 2,"Choose one or two public DNS addresses")
    dns = [public4(v, syn) for v in data["dns_ipv4"]]
    require(len(set(dns)) == len(dns), "Duplicate DNS")
    server = key(data["server_public_key"])
    require(type(data["devices"]) is list and 1 <= len(data["devices"]) <= 50,"Choose 1–50 devices")
    slots, names, keys = set(), set(), {server}
    peers = []
    for d in data["devices"]:
        exact(d,DEVICE_KEYS)
        require(type(d["name"]) is str and bool(re.fullmatch(r"[a-z][a-z0-9-]{0,31}",d["name"])), "Invalid device name")
        require(type(d["os"]) is str and d["os"] in OS, "Invalid client OS")
        require(countint(d["slot"],2,254),"Invalid device slot")
        k = key(d["public_key"])
        require(d["slot"] not in slots and d["name"] not in names and k not in keys,
                "Duplicate device slot, name or public key")
        slots.add(d["slot"]); names.add(d["name"]); keys.add(k)
        peers.append((d, k))
    return endpoint,n4,n6,dns,server,peers

def plan(data):
    endpoint,n4,n6,dns,server,peers = parse(data)
    srv = ["[Interface]","PrivateKey = PRIVATE_KEY_REQUIRED",
           f"Address = {n4[1]}/24, {n6[1]}/64",f"ListenPort = {data['udp_port']}"]
    clients = []
    for d,k in peers:
        a4,a6 = n4[d["slot"]],n6[d["slot"]]
        srv.extend(["","[Peer]",f"# {d['name']}",f"PublicKey = {k}",
                    f"AllowedIPs = {a4}/32, {a6}/128"])
        cfg = ["[Interface]","PrivateKey = PRIVATE_KEY_REQUIRED",
               f"Address = {a4}/32, {a6}/128",f"DNS = {', '.join(dns)}",
               "","[Peer]",f"PublicKey = {server}",f"Endpoint = {endpoint}:{data['udp_port']}",
               "AllowedIPs = 0.0.0.0/0, ::/0","PersistentKeepalive = 25"]
        clients.append({"name":d["name"],"os":d["os"],"template":"\n".join(cfg)+"\n"})
    return {"status":"OFFLINE_PLAN_VALID","environment":data["environment"],
            "deployment_authorized":False,"live_checks":"NOT_RUN",
            "ipv6_policy":"block-egress","firewall_profile":"ufw",
            "server_template":"\n".join(srv)+"\n","clients":clients,
            "required_review":["Verified console and fresh SSH","Real interface and address overlap",
             "Single UDP input; deny tunnel host/peer/private access; IPv6 egress blocked",
             "Scoped IPv4 forwarding and NAT; DNS and kill-switch tested",
             "No template execution; review and approval before every mutation"]}

def no_duplicates(pairs):
    obj = {}
    for k,v in pairs:
        require(k not in obj,"Duplicate JSON field")
        obj[k]=v
    return obj

def main():
    p = argparse.ArgumentParser(description="Offline VPN plan; no deployment")
    p.add_argument("command",choices=["plan"])
    p.add_argument("--config",required=True,type=Path)
    args = p.parse_args()
    try:
        with args.config.open("rb") as f:
            raw = f.read(65537)
        require(len(raw)<=65536,"Configuration too large")
        data=json.loads(raw,object_pairs_hook=no_duplicates)
        print(json.dumps(plan(data),ensure_ascii=False,indent=2))
    except (Invalid, TypeError, OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        print(json.dumps({"status":"INVALID_OR_BLOCKED_INPUT","deployment_authorized":False,
                          "message":"Check public input schema, duplicates, network overlap and recovery-console confirmation. See references/schema.md."}))
        return 2
    return 0

if __name__=="__main__":
    sys.exit(main())
