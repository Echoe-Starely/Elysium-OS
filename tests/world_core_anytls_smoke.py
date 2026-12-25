"""Loopback AnyTLS TCP interop against a released sing-box binary (Python 3.11+).

python tests/world_core_anytls_smoke.py --core PATH --sing-box PATH [--openssl PATH]
"""

import argparse
import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path
import tempfile

from world_core_hy2_smoke import (
    LOOPBACK, CounterServer, SocksPeer, certificates, check_http_landings, child, connects, copy_stream,
    refused, request, stop, transfer, unused_port,
)


async def one_line(reader, writer):
    writer.write(await reader.readuntil(b"\n"))
    await writer.drain()


async def exercise(args, directory):
    certificates(directory, args.openssl)
    domain = "only-the-landing-resolves.invalid"
    server_port = unused_port()
    async with CounterServer(one_line) as origin, SocksPeer({origin.port}, (b"test", b"fixture"), (domain,)) as landing:
        async with SocksPeer({origin.port, landing.port}) as gateway:
            server_config = {
                "inbounds": [{
                    "type": "anytls", "tag": "front", "listen": LOOPBACK, "listen_port": server_port,
                    "users": [{"name": "fixture", "password": "front-test"}],
                    "padding_scheme": ["stop=3", "0=24-24", "1=100-140", "2=70-90,c,50-70"],
                    "tls": {"enabled": True, "certificate_path": "server.pem", "key_path": "server.key"},
                }],
                "outbounds": [{"type": "socks", "tag": "observer", "version": "5",
                               "server": LOOPBACK, "server_port": gateway.port}],
                "route": {"final": "observer"},
            }
            ref_path = directory / "singbox.json"
            ref_path.write_text(json.dumps(server_config), encoding="utf-8")
            args_ref = ["run", "-c", str(ref_path)]

            async def forward_tls(reader, writer):
                upstream, outbound = await asyncio.open_connection(LOOPBACK, server_port)
                try:
                    await asyncio.gather(copy_stream(reader, outbound), copy_stream(upstream, writer))
                finally:
                    outbound.close()

            # Count TLS transport connections without terminating TLS at the observer.
            async with child(args.sing_box, args_ref, directory, "anytls-server", server_port) as reference, CounterServer(forward_tls) as tap:
                front = {"protocol": "anytls", "server": f"{LOOPBACK}:{tap.port}", "server_name": "localhost",
                         "password": "front-test", "ca_file": str(directory / "ca.pem")}
                fixed = {"host": LOOPBACK, "port": landing.port, "username": "test", "password": "fixture"}

                @asynccontextmanager
                async def core(label, mode, exit_config=None, overrides=None):
                    port = unused_port()
                    cfg = {"mode": mode, "listen": f"{LOOPBACK}:{port}", "front": {**front, **(overrides or {})},
                           "connect_timeout_ms": 3000}
                    if exit_config is not None:
                        cfg["landing"] = exit_config
                    path = directory / f"{label}.json"
                    path.write_text(json.dumps(cfg), encoding="utf-8")
                    async with child(args.core, [str(path)], directory, label, port):
                        yield port

                async with core("single", "front") as port:
                    streams = await asyncio.gather(connects(port, origin.port), connects(port, origin.port))
                    assert tap.accepted == 2, "busy AnyTLS session shared across independently active TCP streams"
                    try:
                        for index, (reader, writer) in enumerate(streams):
                            await transfer(reader, writer, f"parallel-{index}\n".encode())
                            assert await reader.read(1) == b"", "origin FIN was lost"
                    finally:
                        for _, writer in streams:
                            writer.close()
                            await writer.wait_closed()
                    # Let the local relay observe both FINs and return its transport to the pool.
                    await asyncio.sleep(0.2)
                    reader, writer = await connects(port, origin.port)
                    try:
                        await transfer(reader, writer, b"reused\n")
                    finally:
                        writer.close()
                    assert tap.accepted == 2, "healthy idle TLS session was not reused"
                    assert gateway.targets == [(LOOPBACK, origin.port)] * 3
                    assert landing.accepted == 0 and origin.accepted == 3
                for label, overrides in (("wrong-front-password", {"password": "incorrect"}),
                                         ("wrong-front-name", {"server_name": "invalid.test"})):
                    async with core(label, "fixed-exit", fixed, overrides) as port:
                        await refused(port, origin.port)
                        assert len(gateway.targets) == 3 and landing.accepted == 0 and origin.accepted == 3
                async with core("wrong-landing-password", "fixed-exit", {**fixed, "password": "incorrect"}) as port:
                    await refused(port, origin.port)
                    assert gateway.targets[3:] == [(LOOPBACK, landing.port)]
                    assert (landing.accepted, landing.targets, origin.accepted) == (1, [], 3)
                await check_http_landings(directory, gateway, origin, core)
                before_gateway, before_origin = gateway.accepted, origin.accepted
                async with core("fixed", "fixed-exit", fixed) as port:
                    reader, writer = await connects(port, origin.port, domain)
                    try:
                        await transfer(reader, writer, b"verified-exit\n")
                    finally:
                        writer.close()
                    assert gateway.targets[before_gateway:] == [(LOOPBACK, landing.port)]
                    assert landing.targets == [(domain, origin.port)] and origin.accepted == before_origin + 1
                    await stop(reference)
                    await refused(port, origin.port)
                    assert (gateway.accepted, landing.accepted, origin.accepted) == (before_gateway + 1, 2, before_origin + 1)
                    async with child(args.sing_box, args_ref, directory, "restarted-anytls-server", server_port):
                        restart_ready = asyncio.get_running_loop().time()
                        async with asyncio.timeout(12):
                            while True:
                                status, reader, writer = await request(port, origin.port, domain)
                                try:
                                    if not status:
                                        await transfer(reader, writer, b"restored\n")
                                        break
                                finally:
                                    writer.close()
                                await asyncio.sleep(0.2)
                        recovery_seconds = asyncio.get_running_loop().time() - restart_ready
                        assert gateway.targets[before_gateway:] == [(LOOPBACK, landing.port)] * 2
                        assert landing.targets == [(domain, origin.port)] * 2 and origin.accepted == before_origin + 2
    print("PASS sing-box AnyTLS TCP: two busy TLS sessions, idle reuse, authenticated fixed SOCKS5/HTTP/HTTPS exits, "
          "front certificate/password and landing authentication rejection, no direct bypass on front loss, "
          f"fixed exit restored in the same Rust process {recovery_seconds:.2f}s after reference readiness")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True, type=lambda p: str(Path(p).resolve(strict=True)))
    parser.add_argument("--sing-box", required=True, type=lambda p: str(Path(p).resolve(strict=True)))
    parser.add_argument("--openssl", default="openssl")
    with tempfile.TemporaryDirectory(prefix="world-core-anytls-") as temp:
        asyncio.run(asyncio.wait_for(exercise(parser.parse_args(), Path(temp)), 50))
