"""Loopback RTR v1 cache for the benchmark. Control commands arrive on stdin."""
import ipaddress
import pathlib
import socket
import struct
import sys


def header(kind, session, length):
    return struct.pack(">BBHI", 1, kind, session, length)


def prefix_pdu(prefix, asn, max_len):
    net = ipaddress.ip_network(prefix)
    size = 20 if net.version == 4 else 32
    return (header(4 if net.version == 4 else 6, 0, size)
            + bytes((1, net.prefixlen, int(max_len), 0))
            + net.network_address.packed + struct.pack(">I", int(asn)))


def respond(conn, data, serial):
    conn.sendall(header(3, 17, 8))
    conn.sendall(data)
    conn.sendall(header(7, 17, 24) + struct.pack(">IIII", serial, 300, 1, 600))


def query(conn, kind, size):
    msg = conn.recv(size, socket.MSG_WAITALL)
    assert len(msg) == size and msg[:2] == bytes((1, kind)), msg


snapshot = bytearray()
with pathlib.Path(sys.argv[1]).open() as rows:
    for row in rows:
        snapshot.extend(prefix_pdu(*row.split()))
delta = (prefix_pdu("11.0.0.0/8", 0, 32)
         + prefix_pdu("2403:c00::/32", 0, 128))


def listener(port):
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.settimeout(120)
    server.listen(1)
    return server


with listener(0) as server:
    port = server.getsockname()[1]
    print(port, flush=True)
    conn, _ = server.accept()
    with conn:
        query(conn, 2, 8)
        respond(conn, snapshot, 1)
        assert input() == "incremental"
        conn.sendall(header(0, 17, 12) + struct.pack(">I", 2))
        query(conn, 1, 12)
        respond(conn, delta, 2)
        assert input() == "disconnect"
print("disconnected", flush=True)
assert input() == "reconnect"
with listener(port) as server:
    conn, _ = server.accept()
    with conn:
        query(conn, 2, 8)
        print("reset", flush=True)
        assert input() == "recover"
        respond(conn, snapshot, 3)
        assert input() == "done"
