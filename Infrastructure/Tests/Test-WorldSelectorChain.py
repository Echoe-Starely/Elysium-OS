"""Exercise the rendered Mihomo selector chain using three distinct loopback sources."""
import argparse
import asyncio
import contextlib
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile


def port(server):
    return server.sockets[0].getsockname()[1]


async def close(writer):
    writer.close()
    with contextlib.suppress(ConnectionError):
        await writer.wait_closed()


async def send_probe_reply(reader, writer):
    try:
        await reader.readuntil(b"\r\n\r\n")
        body = writer.get_extra_info("peername")[0].encode()
        writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
                     + str(len(body)).encode() + b"\r\n\r\n" + body)
        await writer.drain()
    finally:
        await close(writer)


async def copy_until_close(reader, writer):
    while chunk := await reader.read(8192):
        writer.write(chunk)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()


async def fixed_hop(source, allowed, reader, writer):
    """Only relay to the loopback ports allocated for this test."""
    outbound = None
    try:
        version, count = await reader.readexactly(2)
        methods = await reader.readexactly(count)
        if version != 5 or 0 not in methods:
            return
        writer.write(b"\x05\x00")
        await writer.drain()
        if await reader.readexactly(4) != b"\x05\x01\x00\x01":
            return
        address = socket.inet_ntoa(await reader.readexactly(4))
        target, = struct.unpack("!H", await reader.readexactly(2))
        if address != "127.0.0.1" or target not in allowed:
            return
        upstream, outbound = await asyncio.open_connection(address, target, local_addr=(source, 0))
        writer.write(b"\x05\x00\x00\x01" + bytes(6))
        await writer.drain()
        await asyncio.gather(copy_until_close(reader, outbound), copy_until_close(upstream, writer))
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        if outbound:
            await close(outbound)
        await close(writer)


async def verify(renderer, core):
    async with contextlib.AsyncExitStack() as resources:
        async def listen(callback):
            return await resources.enter_async_context(await asyncio.start_server(callback, "127.0.0.1", 0))

        origin = await listen(send_probe_reply)
        landing_peers = []

        async def at_landing(reader, writer):
            landing_peers.append(writer.get_extra_info("peername")[0])
            await fixed_hop("127.0.0.3", {port(origin)}, reader, writer)

        landing = await listen(at_landing)
        entry = await listen(lambda r, w: fixed_hop("127.0.0.2", {port(origin), port(landing)}, r, w))
        with tempfile.TemporaryDirectory(prefix="world-local-chain-") as tmp:
            root = Path(tmp)
            profile, config, controller = root / "source.json", root / "mihomo.json", root / "core.sock"
            profile.write_text(json.dumps({
                "proxies": [
                    {"name":"Airport", "type":"socks5", "server":"127.0.0.1", "port":port(entry)},
                    {"name":"Exit", "type":"socks5", "server":"127.0.0.1", "port":port(landing), "dialer-proxy":"Proxies"},
                ],
                "proxy-groups": [
                    {"name":"Proxies", "type":"select", "proxies":["Airport"]},
                    {"name":"Landing", "type":"select", "proxies":["Exit"]},
                    {"name":"All", "type":"select", "proxies":["Proxies","Landing","DIRECT"]},
                ],
                "rules":["MATCH,All"],
            }))
            subprocess.run([renderer, "render", profile, config, "rule"], check=True, stdout=subprocess.DEVNULL)
            document = json.loads(config.read_text())
            with socket.socket() as unused:
                unused.bind(("127.0.0.1", 0))
                mixed = unused.getsockname()[1]
            document.update({"mixed-port":mixed, "external-controller-unix":str(controller),
                             "listeners":[], "dns":{"enable":False}, "log-level":"silent"})
            config.write_text(json.dumps(document))
            process = await asyncio.create_subprocess_exec(core, "-d", root, "-f", config,
                                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(100):
                    if process.returncode is not None:
                        raise RuntimeError("core stopped during startup")
                    if controller.exists():
                        break
                    await asyncio.sleep(0.05)
                for choice, expected in (("DIRECT","127.0.0.1"), ("Proxies","127.0.0.2"), ("Landing","127.0.0.3")):
                    subprocess.run(["curl","-fsS","--max-time","2","--noproxy","*","--unix-socket", controller,
                                    "-X","PUT","-H","Content-Type: application/json","--data",json.dumps({"name":choice}),
                                    "http://localhost/proxies/All"], check=True)
                    reader, writer = await asyncio.open_connection("127.0.0.1", mixed)
                    try:
                        target = "127.0.0.1:" + str(port(origin))
                        writer.write(f"GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n".encode())
                        await writer.drain()
                        response = await asyncio.wait_for(reader.read(), 4)
                        headers, body = response.split(b"\r\n\r\n", 1)
                        assert b" 200 " in headers.splitlines()[0] and body.decode() == expected, choice
                    finally:
                        await close(writer)
                assert landing_peers == ["127.0.0.2"], landing_peers
                print("PASS direct, airport and landing source addresses; landing received its connection through the airport")
            finally:
                if process.returncode is None:
                    process.terminate()
                    await asyncio.wait_for(process.wait(), 5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("renderer", type=Path)
    parser.add_argument("core", type=Path)
    args = parser.parse_args()
    asyncio.run(verify(args.renderer.resolve(), args.core.resolve()))
