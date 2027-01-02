"""Synthetic UDP, DNS A and STUN binding exchanges inside kill_switch_lab only."""
import select
import socket
import sys

DNS = bytes.fromhex("001201000001000000000000") + b"\x03vpn\x04test\0\0\1\0\1"
ANSWER = DNS[:2] + bytes.fromhex("81800001000100000000") + DNS[12:] + bytes.fromhex(
    "c00c000100010000003c0004c6336463")
STUN = bytes.fromhex("000100002112a442") + b"testtesttest"
PACKETS = {5353: (b"guard", b"guard"), 53: (DNS, ANSWER),
           3478: (STUN, b"\x01\x01\x00\x0c" + STUN[4:] +
                  bytes.fromhex("0020000800011234e721c021"))}


def udp(address):
    return socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM)


def serve():
    listeners = {}
    for address in ("198.51.100.99", "fd99::99"):
        for port, pair in PACKETS.items():
            sock = udp(address)
            sock.bind((address, port))
            listeners[sock] = pair
    while True:
        for sock in select.select(list(listeners), [], [])[0]:
            data, peer = sock.recvfrom(512)
            request, reply = listeners[sock]
            if data == request:
                sock.sendto(reply, peer)


def probe(address, connected):
    import errno
    for port, (request, reply) in PACKETS.items():
        with udp(address) as sock:
            sock.settimeout(0.65)
            try:
                sock.connect((address, port))
                sock.send(request)
                data = sock.recv(512)
            except OSError as exc:
                if connected or not (isinstance(exc, TimeoutError) or exc.errno in
                                     (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EPERM)):
                    raise
            else:
                if not connected or data != reply:
                    raise RuntimeError("Unexpected datagram")


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve()
    else:
        probe(sys.argv[1], sys.argv[2] == "up")
