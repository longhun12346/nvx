"""WHP acceptance of TCP/UDP listener publication using only test-owned endpoints."""

import argparse
import ipaddress
import itertools
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from p8_support import BoundedSidecar, stop_sidecar
from runtime_assets import artifact_args


SERVER = """
import socket, sys
kind = socket.SOCK_STREAM if sys.argv[1] == 'tcp' else socket.SOCK_DGRAM
with socket.socket(type=kind) as s:
    s.bind((sys.argv[3], int(sys.argv[2])))
    s.settimeout(45)
    if kind == socket.SOCK_STREAM:
        s.listen(1)
        print('ready', flush=True)
        conn, _ = s.accept()
        with conn:
            conn.sendall(b'nvx-tcp')
    else:
        print('ready', flush=True)
        data, peer = s.recvfrom(64)
        assert data == b'probe'
        s.sendto(b'nvx-udp', peer)
"""

# Test the gateway's DNS exception and its non-DNS policy with a known listening host socket.
GATEWAY = """
import socket, struct, sys
with socket.socket(type=socket.SOCK_DGRAM) as dns:
    dns.settimeout(6)
    dns.connect(('10.0.0.1', 53))
    query = struct.pack('!6H', 1741, 256, 1, 0, 0, 0) + b'\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01'
    dns.send(query)
    tx, flags = struct.unpack_from('!HH', dns.recv(4096))
    assert tx == 1741 and flags & 0x8000, (tx, flags)
with socket.socket() as s:
    s.settimeout(1)
    assert s.connect_ex(('10.0.0.1', int(sys.argv[1]))) != 0
"""


def check_publication(command, directory, isolated, private_address=None, allow_private=False):
    with subprocess.Popen(
        [*command, "--network", "allow", "--ingress", "host-loopback",
         "--private-networks", "allow" if allow_private else "deny",
         *(["--session-isolation"] if isolated else [])],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ) as process:
        try:
            client = BoundedSidecar(process)
            ids = itertools.count(1)
            deadline = time.monotonic() + 120

            def call(op, **kwargs):
                return client.ok(dict(id=next(ids), op=op, session="net", **kwargs), deadline)

            def start_server(name, protocol, port, address):
                call("exec", execId=name, argv=["python3", "-c", SERVER, protocol, str(port), address])
                while b"ready" not in client.stdout_of(name):
                    if name in client.exits:
                        raise RuntimeError(f"guest listener failed: {client.exits[name]}")
                    client.pump(deadline)

            call("session.open", workspace=str(directory), memoryMiB=512)
            with socket.socket() as private:
                private.bind(("127.0.0.1", 0))
                private.listen()
                call("exec", execId="gateway",
                     argv=["python3", "-c", GATEWAY, str(private.getsockname()[1])])
                client.succeeded(["gateway"], deadline)
            if private_address:
                # A listening socket on our own interface is a positive control for the deny case.
                with socket.socket() as lan:
                    lan.bind((private_address, 0))
                    lan.listen(1)
                    call("exec", execId="lan", argv=["python3", "-c",
                         "import socket,sys; s=socket.socket(); s.settimeout(2); "
                         "assert (s.connect_ex((sys.argv[1],int(sys.argv[2])))==0)==(sys.argv[3]=='yes')",
                         private_address, str(lan.getsockname()[1]), "yes" if allow_private else "no"])
                    client.succeeded(["lan"], deadline)
            for protocol, kind in [("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)]:
                port = call("port.allocate", protocol=protocol)["port"]
                address = ("127.0.0.1", port)
                with socket.socket(type=kind) as occupied:
                    occupied.bind(address)
                    if kind == socket.SOCK_STREAM:
                        occupied.listen()
                    start_server(protocol, protocol, port, "0.0.0.0")
                    result = call("port.check", protocol=protocol, port=port, waitMs=0)
                    assert result["state"] == "conflict" and result["owner"]["pid"] == os.getpid(), result
                result = call("port.check", protocol=protocol, port=port, waitMs=10000)
                assert result["state"] == "published" and result["hostAddress"] == address[0], result
                if private_address and kind == socket.SOCK_STREAM:
                    with socket.socket() as lan:
                        lan.settimeout(1)
                        assert lan.connect_ex((private_address, port)) != 0
                with socket.socket(type=kind) as host:
                    host.settimeout(5)
                    host.connect(address)
                    if kind == socket.SOCK_DGRAM:
                        host.send(b"probe")
                    assert host.recv(64) == f"nvx-{protocol}".encode()
                client.succeeded([protocol], deadline)
            port = call("port.allocate", protocol="tcp")["port"]
            start_server("private", "tcp", port, "127.0.0.1")
            result = call("port.check", protocol="tcp", port=port, waitMs=3500)
            assert result["state"] == "unpublished", result
            call("session.close")
        finally:
            stop_sidecar(process)


def main():
    parser = argparse.ArgumentParser()
    for flag in ("--nvxd", "--repo", "--initrd"):
        parser.add_argument(flag, type=Path, required=True)
    parser.add_argument("--host-private-ip", type=ipaddress.IPv4Address,
                        help="also verify deny/allow against a listener on this host's private interface")
    args = parser.parse_args()
    if args.host_private_ip and not any(args.host_private_ip in ipaddress.ip_network(net)
                                        for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        parser.error("--host-private-ip must be an RFC 1918 IPv4 address")
    with tempfile.TemporaryDirectory(prefix="nvxd-network-") as tmp:
        base = Path(tmp)
        workspace = base / "workspace"
        workspace.mkdir()
        command = [str(args.nvxd), *artifact_args(args.repo, args.initrd), "--cpu-profile", "host",
                   "--state-dir", str(base / "state"), "--capability-cache", "none"]
        for isolated in (False, True):
            address = str(args.host_private_ip) if args.host_private_ip else None
            check_publication(command, workspace, isolated, address)
            if address:
                check_publication(command, workspace, isolated, address, allow_private=True)


if __name__ == "__main__":
    main()
