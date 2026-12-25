"""Loopback VLESS/REALITY/Vision and XUDP interop with an independent sing-box server."""
import argparse
import asyncio
import copy
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import uuid

from world_core_hy2_smoke import (
    CounterServer, SocksPeer, certificates, child, connects, copy_stream,
    refused, stop, transfer, unused_port,
)
from world_core_udp_wire import endpoint


def keypair(binary):
    text = subprocess.check_output([binary, "generate", "reality-keypair"], text=True)
    values = dict(line.split(": ", 1) for line in text.splitlines() if ": " in line)
    return values["PrivateKey"], values["PublicKey"]


async def main(args, work):
    certificates(work, args.openssl)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(work / "server.pem", work / "server.key")
    tls.set_alpn_protocols(["h2", "http/1.1"])

    async def sink(reader, _writer):
        await reader.read()

    sources = []
    async def echo(reader, writer):
        sources.append(writer.get_extra_info("peername")[0])
        await copy_stream(reader, writer)

    async with CounterServer(sink, tls) as handshake, CounterServer(echo, tls) as origin:
        creds = (b"fixture-user", b"fixture-password")
        async with SocksPeer({origin.port}, creds) as landing:
            private_key, public_key = keypair(args.sing_box)
            user_id = str(uuid.uuid4())
            front_port = unused_port()
            short_id = "013caf42"
            peer = {
                "inbounds": [{"type":"vless", "listen":"127.0.0.1", "listen_port":front_port,
                    "users":[{"uuid":user_id, "flow":"xtls-rprx-vision"}],
                    "tls":{"enabled":True, "server_name":"localhost",
                        "reality":{"enabled":True, "handshake":{"server":"127.0.0.1","server_port":handshake.port},
                            "private_key":private_key, "short_id":[short_id]}}}],
                "outbounds":[{"type":"direct","tag":"front","inet4_bind_address":"127.0.0.2"}],
                "route":{"final":"front"},
            }
            (work / "peer.json").write_text(json.dumps(peer))
            node = {"name":"mitce-front","type":"vless","network":"tcp","server":"127.0.0.1",
                "port":front_port,"uuid":user_id,"tls":True,"udp":True,"servername":"localhost",
                "flow":"xtls-rprx-vision","client-fingerprint":"chrome","packet-encoding":"xudp",
                "reality-opts":{"public-key":public_key,"short-id":short_id}}
            (work / "node.json").write_text(json.dumps(node))
            wrong = copy.deepcopy(node)
            wrong["name"] = "wrong-key"
            wrong["reality-opts"]["public-key"] = keypair(args.sing_box)[1]
            bad_short = copy.deepcopy(node)
            bad_short["name"] = "wrong-short-id"
            bad_short["reality-opts"]["short-id"] = "aabb"
            profile = {"proxies":[node, wrong, bad_short, {"name":"exit","type":"socks5",
                "server":"127.0.0.1","port":landing.port,"dialer-proxy":"fronts",
                "username":creds[0].decode(),"password":creds[1].decode()}],
                "proxy-groups":[{"name":"fronts","type":"select","proxies":["mitce-front","wrong-key","wrong-short-id"]},
                    {"name":"path","type":"select","proxies":["fronts","exit"]}],
                "rules":["MATCH,path"]}
            (work / "profile.json").write_text(json.dumps(profile))
            listen = unused_port()
            control = work / "world.sock"
            (work / "boot.json").write_text(json.dumps({"listen":f"127.0.0.1:{listen}",
                "control_socket":str(control), "active":"test", "profiles":{"test":str(work / "profile.json")},
                "connect_timeout_ms":4500}))
            def select(group, member):
                subprocess.run([args.core,"ctl",control,"select",group,member],check=True,
                                stdout=subprocess.DEVNULL, timeout=4)

            async def tls_roundtrip():
                reader, writer = await connects(listen, origin.port)
                context = ssl.create_default_context(cafile=str(work / "ca.pem"))
                context.minimum_version = ssl.TLSVersion.TLSv1_3
                await writer.start_tls(context, server_hostname="localhost", ssl_handshake_timeout=4)
                await asyncio.wait_for(transfer(reader, writer, os.urandom(256*1024)), 6)
                writer.close()
                await writer.wait_closed()

            async with child(args.sing_box, ["run","-c","peer.json"],work,"reference",front_port) as server:
                async with child(args.core, ["boot.json"],work,"world",listen):
                    await tls_roundtrip()
                    assert sources == ["127.0.0.2"] and not landing.targets
                    print("PASS single front REALITY/Vision, TLS 1.3, 256 KiB bidirectional")
                    select("path","exit")
                    await tls_roundtrip()
                    assert sources == ["127.0.0.2","127.0.0.1"] and len(landing.targets)==1
                    print("PASS same front through authenticated SOCKS5, TLS 1.3, 256 KiB")
                    before = (landing.accepted, origin.accepted)
                    for member in ["wrong-key","wrong-short-id"]:
                        select("fronts",member)
                        await refused(listen,origin.port)
                        assert before == (landing.accepted,origin.accepted)
                    print("PASS wrong public key and wrong short ID reach neither landing nor origin")
                    select("fronts","mitce-front")
                    if args.rust_tests:
                        def respond(transport, body, source):
                            assert source[0]=="127.0.0.2"
                            transport.sendto(body, source)
                        async with endpoint("127.0.0.1",respond) as datagrams:
                            env = dict(os.environ, WORLD_TEST_VLESS_NODE=str(work/"node.json"),
                                       WORLD_TEST_UDP_TARGET=f"127.0.0.1:{datagrams.port}")
                            proc = await asyncio.create_subprocess_exec(args.rust_tests, "--exact",
                                "udp_route::tests::reality_xudp_wire", "--ignored",env=env)
                            assert await asyncio.wait_for(proc.wait(),12)==0 and len(datagrams.peers)==3
                        print("PASS XUDP three payloads including 8 KiB, UDP/443 rejected locally")
                    await stop(server)
                    await refused(listen,origin.port)
                    assert before == (landing.accepted,origin.accepted)
                    print("PASS front offline reaches neither landing nor origin")


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--core",type=lambda p:Path(p).resolve(),required=True)
    cli.add_argument("--sing-box",type=lambda p:Path(p).resolve(),required=True)
    cli.add_argument("--rust-tests",type=lambda p:Path(p).resolve())
    cli.add_argument("--openssl",default="openssl")
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(main(cli.parse_args(), Path(tmp)))
