"""Explicitly re-enable an existing down wg0 in a dedicated guarded Linux netns."""
import argparse
import ipaddress
import json
import subprocess
import sys
import time

from device_check import command, guard, topology
from vpn_plan import require


def barrier():
    wg = topology()
    rules = json.loads(command("nft", "-j", "list", "chain", "inet", "matreshka", "output"))
    chains = [item["chain"] for item in rules["nftables"] if "chain" in item]
    require(len(chains) == 1 and chains[0]["hook"] == "output"
            and chains[0]["policy"] == "drop", "No default drop")
    return wg


def recover(gateway):
    address = ipaddress.IPv4Address(gateway)
    require(any(address in ipaddress.ip_network(net)
                for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")), "Private peer")
    original = barrier()
    require("UP" not in original["flags"], "Already up")
    peer, v4, v6 = command("wg", "show", "wg0", "allowed-ips").split()
    require({v4, v6} == {"0.0.0.0/0", "::/0"}, "Full tunnel only")
    identity = original["ifindex"], peer

    def unchanged():
        require(barrier()["ifindex"] == identity[0], "Link replaced")

    unchanged()
    command("ip", "link", "set", "wg0", "up")
    try:
        for family in ("-4", "-6"):
            unchanged()
            if not json.loads(command("ip", family, "-j", "route", "show", "default")):
                command("ip", family, "route", "add", "default", "dev", "wg0")
        unchanged()
        command("ping", "-I", "wg0", "-c", "1", "-W", "2", str(address))
        for _ in range(30):
            info = json.loads(command("ip", "-j", "addr", "show", "dev", "wg0"))[0]["addr_info"]
            families = {a["family"] for a in info if a["scope"] == "global"
                        and not a.get("tentative") and not a.get("dadfailed")}
            if families == {"inet","inet6"}:
                break
            time.sleep(0.1)
        else:
            raise ValueError("Missing address after reactivation")
        require(guard() == identity, "Peer changed")
        unchanged()
    except (Exception, KeyboardInterrupt):
        # Never touch a replacement link. Leave the namespace filter in place.
        if topology()["ifindex"] == identity[0]:
            command("ip", "link", "set", "wg0", "down")
        raise


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--restore-wg0", action="store_true")
    args = parser.parse_args()
    state = "BLOCKED"
    try:
        require(args.restore_wg0, "Explicit confirmation required")
        print("RECOVERING", file=sys.stderr, flush=True)
        recover(sys.stdin.readline(64).strip())
        state = "TUNNEL_RESTORED_RECHECK_REQUIRED"
    except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError, KeyboardInterrupt):
        pass
    print(json.dumps(dict(status=state, launch_authorized=False, egress="NOT_RUN")))
    return 2 if state == "BLOCKED" else 0


if __name__ == "__main__":
    sys.exit(main())
