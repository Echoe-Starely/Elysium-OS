"""Exercise standard Trojan/TLS against an independent loopback wire implementation."""

import argparse
import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
from hashlib import sha224
from hmac import compare_digest
import json
from pathlib import Path
import ssl
import tempfile

from world_core_hy2_smoke import (
    CounterServer, LOOPBACK, SocksPeer, address, certificates, check_http_landings, child,
    connects, copy_stream, echo, refused, transfer, unused_port,
)


class TrojanPeer(CounterServer):
    """Parse the TLS-protected Trojan CONNECT record before dialing an allowed loopback port."""

    def __init__(self, directory, allowed_ports, bind_port=0):
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(directory / "server.pem", directory / "server.key")
        super().__init__(self.handle_trojan, tls=tls)
        self.allowed_ports = allowed_ports
        self.bind_port = bind_port
        self.targets = []
        self.password = sha224(b"trojan-fixture").hexdigest().encode()

    async def __aenter__(self):
        self.server = await asyncio.start_server(
            self.handle, LOOPBACK, self.bind_port, ssl=self.tls, ssl_shutdown_timeout=1,
        )
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def handle_trojan(self, reader, writer):
        credential = await reader.readexactly(56)
        if not compare_digest(credential, self.password):
            return
        cr, lf, command, kind = await reader.readexactly(4)
        assert (cr, lf, command) == (13, 10, 1)
        host = await address(reader, kind)
        port = int.from_bytes(await reader.readexactly(2), "big")
        assert await reader.readexactly(2) == b"\r\n"
        assert host == LOOPBACK and port in self.allowed_ports
        self.targets.append((host, port))
        remote, outbound = await asyncio.open_connection(LOOPBACK, port)
        try:
            await asyncio.gather(copy_stream(reader, outbound), copy_stream(remote, writer))
        finally:
            outbound.close()


BANNER = b"220 fixture ready\r\n"


async def server_first(reader, writer):
    writer.write(BANNER)
    await writer.drain()
    await echo(reader, writer)


async def exercise(args, directory):
    certificates(directory, args.openssl)
    domain = "only-the-exit-resolves.invalid"
    async with CounterServer(server_first) as origin, SocksPeer(
        {origin.port}, (b"test", b"fixture"), (domain,)
    ) as landing:
        allowed_ports = {origin.port, landing.port}
        async with AsyncExitStack() as servers:
            reference = await servers.enter_async_context(TrojanPeer(directory, allowed_ports))
            front = {
                "protocol": "trojan", "server": f"{LOOPBACK}:{reference.port}",
                "server_name": "localhost", "ca_file": str(directory / "ca.pem"),
                "password": "trojan-fixture",
            }
            exit_node = {"host": LOOPBACK, "port": landing.port,
                         "username": "test", "password": "fixture"}

            @asynccontextmanager
            async def core(label, mode, exit_config=None, overrides=None):
                port = unused_port()
                config = {"mode": mode, "listen": f"{LOOPBACK}:{port}",
                          "front": {**front, **(overrides or {})}, "connect_timeout_ms": 2500}
                if exit_config is not None:
                    config["landing"] = exit_config
                path = directory / f"{label}.json"
                path.write_text(json.dumps(config), encoding="utf-8")
                async with child(args.core, [str(path)], directory, label, port):
                    yield port

            async with core("single", "front") as port:
                streams = await asyncio.gather(connects(port, origin.port), connects(port, origin.port))
                try:
                    # No application bytes from either client until both origins send banners.
                    for reader, writer in streams:
                        assert await asyncio.wait_for(reader.readexactly(len(BANNER)), 4) == BANNER
                        await transfer(reader, writer, b"hello")
                    assert reference.targets == [(LOOPBACK, origin.port)] * 2
                    assert (reference.accepted, origin.accepted, landing.accepted) == (2, 2, 0)
                finally:
                    for _, writer in streams:
                        writer.close()

            async with core("fixed", "fixed-exit", exit_node) as port:
                reader, writer = await connects(port, origin.port, domain)
                try:
                    assert await asyncio.wait_for(reader.readexactly(len(BANNER)), 4) == BANNER
                    await transfer(reader, writer, b"through-landing")
                finally:
                    writer.close()
                assert reference.targets == [(LOOPBACK, origin.port)] * 2 + [(LOOPBACK, landing.port)]
                assert landing.targets == [(domain, origin.port)]

            for label, overrides in [
                ("bad-cert-name", {"server_name": "wrong.invalid"}),
                ("bad-front-password", {"password": "wrong-password"}),
            ]:
                async with core(label, "fixed-exit", exit_node, overrides) as port:
                    await refused(port, origin.port)
            assert len(reference.targets) == 3
            assert (landing.accepted, origin.accepted) == (1, 3)

            async with CounterServer(echo) as http_origin:
                await check_http_landings(directory, reference, http_origin, core)

            # Keep the candidate alive across all three observations. Only the front is restarted.
            async with core("front-recovery", "fixed-exit", exit_node) as port:
                async def check_fixed_exit():
                    reader, writer = await connects(port, origin.port, domain)
                    try:
                        assert await reader.readexactly(len(BANNER)) == BANNER
                        await transfer(reader, writer, b"still-via-fixed-exit")
                    finally:
                        writer.close()
                        await writer.wait_closed()

                await check_fixed_exit()
                assert reference.targets[-1] == (LOOPBACK, landing.port)
                assert (landing.accepted, origin.accepted) == (2, 4)
                await servers.aclose()
                await refused(port, origin.port)
                assert (landing.accepted, origin.accepted) == (2, 4)
                recovered = await servers.enter_async_context(TrojanPeer(directory, allowed_ports, reference.port))
                await check_fixed_exit()
                assert recovered.targets == [(LOOPBACK, landing.port)]
                assert landing.targets == [(domain, origin.port)] * 3
                assert (landing.accepted, origin.accepted) == (3, 5)
    print("PASS Trojan/TLS wire fixture: concurrent independent TLS connections, server-first TCP, "
          "authenticated SOCKS5/HTTP/HTTPS fixed exits, bad front certificate/password and bad HTTPS "
          "landing certificate rejected, stopped front failed closed and same core recovered its fixed exit")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=lambda p: str(Path(p).resolve(strict=True)), required=True)
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="world-core-trojan-") as temp:
        asyncio.run(asyncio.wait_for(exercise(args, Path(temp)), 45))
