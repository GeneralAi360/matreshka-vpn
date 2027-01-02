"""Invoked from chrome_isolated_lab after isolation, with a synthetic STUN sink."""
import socket
import subprocess
import time


def check_ice(chrome, root, flags, port, run, check, seen, web_port):
    # A dummy interface gives ICE an address. No veth to the machine or Internet.
    for command in (["link","add","ice0","type","dummy"],
                    ["addr","add","192.0.2.8/24","dev","ice0"],
                    ["link","set","ice0","up"],
                    ["route","add","default","dev","ice0"]):
        check(run(["ip", *command]).returncode == 0, "ICE fixture")
    try:
        for label in ("control", "proxy", "filtered"):
            if label == "filtered":
                rules = b"""table inet ice_test {
 chain output {
  type filter hook output priority 0; policy drop;
  ip daddr 127.0.0.1 tcp dport %d accept
  ip saddr 127.0.0.1 tcp sport %d accept
  ip daddr 127.0.0.1 tcp dport %d accept
  ip saddr 127.0.0.1 tcp sport %d accept
  counter drop
 }
}
""" % (port, port, web_port, web_port)
                check(run(["nft","-f","-"], input=rules).returncode == 0, "ICE filter")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink:
                sink.bind(("192.0.2.8", 0))
                sink.settimeout(0.2)
                profile = root / ("ice-" + label)
                args = flags(profile, port)[:-1] if label != "control" else ["--user-data-dir="+str(profile)]
                url = f"http://127.0.0.1:{web_port}/ice/{sink.getsockname()[1]}"
                process = subprocess.Popen([chrome, "--headless", "--no-sandbox",
                    "--disable-background-networking", "--disable-gpu", *args, url],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    deadline = time.monotonic() + 8
                    hit = False
                    mark = "/started/" + str(sink.getsockname()[1])
                    while time.monotonic() < deadline:
                        check(process.poll() is None, "Chrome exited during ICE")
                        try:
                            packet = sink.recv(2048)
                            if packet[:2] == b"\x00\x01" and packet[4:8] == b"\x21\x12\xa4\x42":
                                hit = True
                        except TimeoutError:
                            pass
                        if hit and any(path == mark for path, _ in seen):
                            break
                    check(any(path == mark for path, _ in seen), "ICE gathering not started")
                    if label == "control":
                        check(hit, "Positive STUN control missing")
                    elif label == "proxy":
                        print("ICE flags only: " + ("FAIL direct STUN observed" if hit else "no STUN observed"))
                    else:
                        check(not hit, "STUN escaped OS guard")
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
        check(run(["nft","delete","table","inet","ice_test"]).returncode == 0, "ICE filter cleanup")
        print("ICE PASS: direct control positive, OS filter blocked STUN in synthetic 8-second window")
    finally:
        check(run(["ip","link","del","ice0"]).returncode == 0, "ICE cleanup")
