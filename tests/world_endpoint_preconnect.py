"""Exercise World landing preconnect and its profile switches on Linux loopback."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile


def unused_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def destination(reader, writer, protocol, first):
    if protocol == "socks5":
        assert first + await reader.readexactly(2) == b"\x05\x01\x02"
        writer.write(b"\x05\x02")
        assert await reader.readexactly(14) == b"\x01\x04test\x07fixture"
        writer.write(b"\x01\x00")
        assert await reader.readexactly(4) == b"\x05\x01\x00\x03"
        size = (await reader.readexactly(1))[0]
        host = (await reader.readexactly(size)).decode()
        assert await reader.readexactly(2) == b"\x01\xbb"
        writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        return host
    line = (first + await reader.readuntil(b"\r\n\r\n")).decode()
    first, *headers = line.split("\r\n")
    method, target, version = first.split()
    assert method == "CONNECT" and version == "HTTP/1.1" and target.endswith(":443")
    assert "Proxy-Authorization: Basic dGVzdDpmaXh0dXJl" in headers
    writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    return target[:-4]


async def request(entry, host, port=443):
    reader, writer = await asyncio.open_connection("127.0.0.1", entry)
    try:
        writer.write(b"\x05\x01\x00")
        assert await reader.readexactly(2) == b"\x05\x00"
        writer.write(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + port.to_bytes(2, "big"))
        assert (await reader.readexactly(10))[:2] == b"\x05\x00"
        writer.write(b"ping")
        assert await reader.readexactly(4) == b"pong"
    finally:
        writer.close()
        await writer.wait_closed()


async def check(artifacts, temp, cert, key, front, protocol, enabled=True, anytls_trial=None):
    accepts = asyncio.Queue()
    active = set()

    async def landing(reader, writer):
        active.add(asyncio.current_task())
        first_byte = asyncio.create_task(reader.readexactly(1))
        host_result = asyncio.get_running_loop().create_future()
        await accepts.put((first_byte, host_result))
        try:
            # Record exactly when the first application byte arrives even if a
            # partial handshake would never complete.
            first = await first_byte
            host_result.set_result(await destination(reader, writer, protocol, first))
            assert await reader.readexactly(4) == b"ping"
            writer.write(b"pong")
            await writer.drain()
        except asyncio.IncompleteReadError:
            pass
        finally:
            writer.close()
            await writer.wait_closed()
            active.discard(asyncio.current_task())

    tls = None
    if protocol == "https":
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
    async def echo(reader, writer):
        try:
            if await reader.readexactly(4) == b"ping":
                writer.write(b"pong")
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async with (await asyncio.start_server(landing, "127.0.0.1", 0, ssl=tls) as server,
                await asyncio.start_server(echo, "127.0.0.1", 0) as echo_server):
        port = server.sockets[0].getsockname()[1]
        entry = unused_port()
        readiness = unused_port()
        while readiness == entry:
            readiness = unused_port()
        carrier_kind = socket.SOCK_DGRAM if front == "hysteria2" else socket.SOCK_STREAM
        carrier = unused_port(carrier_kind)
        while carrier in (entry, readiness):
            carrier = unused_port(carrier_kind)
        source, render = temp / "profile.json", temp / "render.json"
        profile = {
            "proxies": [
                {"name": "front", "type": front, "server": "127.0.0.1", "port": carrier,
                 "password": "fixture", "sni": "localhost"},
                {"name": "landing", "type": "http" if protocol == "https" else protocol,
                 "server": "127.0.0.1", "port": port, "dialer-proxy": "selected-front",
                 "tls": protocol == "https", "sni": "localhost", "username": "test", "password": "fixture"},
            ],
            "proxy-groups": [{"name": "selected-front", "type": "select", "proxies": ["front"]}],
            "rules": ["MATCH,landing"],
        }
        if enabled is not None:
            profile["elysium-socks5-preconnect"] = enabled
        if anytls_trial is not None:
            profile["elysium-anytls-preconnect"] = anytls_trial
        source.write_text(json.dumps(profile))
        subprocess.run([artifacts / "elysium-world", "render", source, render], check=True)
        runtime = json.loads(render.read_text())
        assert runtime["proxies"][1].get("elysium-preconnect", False) is (enabled is True)
        assert runtime["proxies"][1].get("elysium-anytls-preconnect", False) is bool(enabled and anytls_trial)
        runtime.update({
            "listeners": [
                {"name": "world-transparent", "type": "socks", "listen": "127.0.0.1", "port": entry, "proxy": "landing"},
                {"name": "fixture-ready", "type": "socks", "listen": "127.0.0.1", "port": readiness, "proxy": "DIRECT"},
                {"name": "fixture-carrier", "type": front, "listen": "127.0.0.1", "port": carrier,
                 "certificate": str(cert), "private-key": str(key),
                 "users": [{"password": "fixture"}] if front == "trojan" else {"test": "fixture"},
                 "proxy": "DIRECT"},
            ],
            "external-controller-unix": str(temp / "control"), "dns": {"enable": False},
            "mixed-port": 0, "geodata-mode": False, "geo-auto-update": False,
        })
        render.write_text(json.dumps(runtime))
        core = await asyncio.create_subprocess_exec(artifacts / "mihomo", "-d", temp, "-f", render,
                                                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
                                                    env={**os.environ, "SSL_CERT_FILE": str(cert)})
        try:
            for _ in range(80):
                if core.returncode is not None:
                    raise RuntimeError((await core.stdout.read()).decode())
                try:
                    await request(readiness, "127.0.0.1", echo_server.sockets[0].getsockname()[1])
                    break
                except (ConnectionError, asyncio.IncompleteReadError):
                    await asyncio.sleep(.05)
            else:
                raise TimeoutError("core accepted no direct request after startup")
            await request(entry, "first.example")
            _, first_host = await accepts.get()
            assert await first_host == "first.example"
            if enabled and (front != "anytls" or anytls_trial):
                quiet, next_host = await accepts.get()
                await asyncio.sleep(.15)
                assert not quiet.done(), "standby sent application bytes before demand"
                await request(entry, "second.example")
                assert await next_host == "second.example"
                print(f"PASS {front} -> {protocol}: second target used the silent standby", flush=True)
            else:
                await asyncio.sleep(.3)
                assert accepts.empty(), "disabled preconnect opened a spare connection"
                await request(entry, "second.example")
                _, second_host = await accepts.get()
                assert await second_host == "second.example"
                print(f"PASS {front} -> {protocol}: ordinary connection (master={enabled}, AnyTLS={anytls_trial})", flush=True)
        except Exception:
            if core.returncode is None:
                core.terminate()
            output, _ = await core.communicate()
            print(output.decode(errors="replace"), flush=True)
            raise
        finally:
            if core.returncode is None:
                core.terminate()
            await core.communicate()
            await asyncio.gather(*active)


async def main(artifacts):
    with tempfile.TemporaryDirectory(prefix="world-endpoint-") as folder:
        temp = Path(folder)
        cert, key = temp / "cert.pem", temp / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        for front in ("trojan", "hysteria2"):
            for protocol in ("socks5", "http", "https"):
                await asyncio.wait_for(check(artifacts, temp, cert, key, front, protocol), 12)
        for front, enabled in (("hysteria2", False), ("trojan", None)):
            await asyncio.wait_for(check(artifacts, temp, cert, key, front, "socks5", enabled), 12)
        for enabled, anytls_trial in ((True, None), (False, True), (True, True)):
            await asyncio.wait_for(check(artifacts, temp, cert, key, "anytls", "socks5", enabled, anytls_trial), 12)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path, help="directory containing Linux mihomo and elysium-world")
    asyncio.run(main(parser.parse_args().artifacts.resolve()))
