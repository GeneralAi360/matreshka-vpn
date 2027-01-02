"""Read-only Linux WireGuard namespace check. No DNS, proxies or redirects."""
import argparse
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

from vpn_plan import Invalid, no_duplicates, public4, require

SOURCES = ("api.ipify.org", "checkip.amazonaws.com")


def command(*args):
    return subprocess.run(args, capture_output=True, check=True, text=True,
                          timeout=4, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}).stdout


def topology():
    require(sys.platform == "linux" and not os.path.samefile(
        "/proc/self/ns/net", "/proc/1/ns/net"), "Dedicated netns required")
    links = json.loads(command("ip", "-j", "-d", "link"))
    require({x["ifname"] for x in links} == {"lo", "wg0"}, "Additional link")
    lo, wg = sorted(links, key=lambda x: x["ifname"])
    require("LOOPBACK" in lo["flags"]
            and wg["linkinfo"]["info_kind"] == "wireguard", "Unexpected link")
    return wg


def guard():
    wg = topology()
    require("UP" in wg["flags"], "Tunnel down")
    for family in ("-4", "-6"):
        routes = json.loads(command("ip", family, "-j", "route", "show", "default"))
        require(len(routes) == 1 and routes[0]["dev"] == "wg0", "Missing default")
    peer, stamp = command("wg", "show", "wg0", "latest-handshakes").split()
    require(0 <= time.time() - int(stamp) <= 180 and int(stamp) > 0, "Handshake stale")
    return wg["ifindex"], peer


def observe(host, address, index):
    context = ssl.create_default_context()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        raw.settimeout(5)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"wg0\0")
        require(socket.if_nametoindex("wg0") == index, "Link changed")
        raw.connect((address, 443))
        with context.wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                require(response.status == 200, "HTTP error")
                body = response.read(65)
                require(len(body) <= 64, "Oversize")
                return public4(body.decode("ascii").strip())


def verify(config, consent):
    require(consent is True, "Consent required")
    require(type(config) is dict and set(config) == {"expected", *SOURCES}, "Schema")
    values = {k: public4(v) for k, v in config.items()}
    require(len(set(values.values())) == 3, "Distinct targets required")
    identity = guard()
    for host in SOURCES:
        require(guard() == identity, "Changed before probe")
        require(observe(host, values[host], identity[0]) == values["expected"], "Mismatch")
        require(guard() == identity, "Changed during probe")


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--targets", type=Path)
    parser.add_argument("--allow-egress", action="store_true")
    args = parser.parse_args()
    out = dict(scope="linux_wg_namespace", guard="NOT_RUN", egress="NOT_RUN",
               launch_authorized=False, readiness="BLOCKED")
    try:
        guard()
        out["guard"] = "PASS"
        if args.allow_egress:
            require(args.targets and args.targets.stat().st_size <= 1024, "Targets required")
            config = json.loads(args.targets.read_bytes(), object_pairs_hook=no_duplicates)
            out["egress"] = "FAIL"
            verify(config, args.allow_egress)
            out["egress"] = "PASS"
    except (Invalid, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError,
            http.client.HTTPException, RecursionError):
        out["guard"] = "FAIL" if out["guard"] != "PASS" else "NOT_RUN"
        print(json.dumps(out))
        return 2
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
