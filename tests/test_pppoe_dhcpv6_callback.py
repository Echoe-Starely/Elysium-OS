"""Exercise the image's ppp6-up with native ash, UCI, ucode and ubusd in a scratch chroot."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "platform/openwrt/tools"))
from guard_pppoe_dhcpv6 import guarded


SERVER = '''
let uloop = require("uloop"), fs = require("fs");
uloop.init();
let bus = require("ubus").connect();
let objects = map(["wan", "wan6"], function(name) {
    return bus.publish("network.interface." + name, {status: {call: function(req) {
        req.reply(json(fs.readfile("/case.json"))[name]);
    }}});
});
fs.writefile("/ready", "yes");
uloop.run();
'''
PROTO = '''
proto_init_update() { echo "init $*" >> /events; }
proto_set_keep() { echo "keep $*" >> /events; }
proto_add_ipv6_address() { echo "address $*" >> /events; }
proto_send_update() { echo "update $*" >> /events; }
json_init() { :; }
json_add_string() { echo "string $*" >> /events; }
json_add_boolean() { echo "boolean $*" >> /events; }
json_close_object() { :; }
json_dump() { echo "{}"; }
'''
WAN = "config interface 'wan'\n option proto 'pppoe'\n option username 'test-user'\n option password 'test-secret'\n"
WAN6 = "config interface 'wan6'\n option proto 'dhcpv6'\n option device '@wan'\n option reqprefix '56'\n"
STATUS = {"wan": {"proto": "pppoe"}, "wan6": {"proto": "dhcpv6", "dynamic": False, "autostart": True}}


def write(root, path, data, mode=0o644):
    file = root / path.lstrip("/")
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(data)
    file.chmod(mode)


def stage(source, root):
    loader = "/lib/ld-musl-x86_64.so.1"
    paths = ["/bin/busybox", "/usr/bin/ucode", "/sbin/ubusd",
             *["/usr/lib/ucode/" + name + ".so" for name in ["uci", "ubus", "uloop", "fs"]]]
    libs = {loader}
    for path in paths:
        deps = subprocess.run(["chroot", source, loader, "--list", path], capture_output=True, text=True)
        libs.update(re.findall(r"=> (/[^\s]+)", deps.stdout))
    for path in [*paths, *libs]:
        target = root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / path.lstrip("/"), target)
    (root / "bin/sh").symlink_to("busybox")
    (root / "var/run/ubus").mkdir(parents=True)
    write(root, "/dev/null", "")
    os.mknod(root / "dev/urandom", stat.S_IFCHR | 0o444, os.makedev(1, 9))
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/sh\n")
    write(root, "/etc/group", "root:x:0:\n")
    write(root, "/lib/netifd/netifd-proto.sh", PROTO)
    write(root, "/etc/ppp/ip-up.d/test", '#!/bin/sh\necho "hook $6" >> /events\n', 0o755)
    write(root, "/bin/ubus", '#!/bin/sh\necho "$1 $2 $3" >> /events\n', 0o755)
    write(root, "/bin/fw3", '#!/bin/sh\necho wan\n', 0o755)
    write(root, "/server.uc", SERVER)
    callback = guarded((source / "lib/netifd/ppp6-up").read_bytes())
    (root / "lib/netifd/ppp6-up").write_bytes(callback)
    return hashlib.sha256(callback).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("openwrt_rootfs", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        digest = stage(args.openwrt_rootfs, root)
        base = ["chroot", root]
        env = {"PATH": "/bin:/sbin:/usr/bin", "IFNAME": "pppoe-wan", "LLLOCAL": "fe80::1",
               "AUTOIPV6": "1", "EXTENDPREFIX": "1", "REQPREFIX": "56", "PEERDNS": "0"}
        rows = []

        def check(name, dynamic, config=WAN + WAN6, logical="wan", runtime=None, **overrides):
            write(root, "/etc/config/network", config)
            write(root, "/case.json", json.dumps(STATUS if runtime is None else runtime))
            write(root, "/events", "")
            subprocess.run([*base, "/bin/sh", "/lib/netifd/ppp6-up", "a", "b", "c", "d", "e", logical],
                           env={**env, **overrides}, check=True, timeout=5)
            events = (root / "events").read_text().splitlines()
            assert events[:5] == ["init pppoe-wan 1 1", "keep 1", "address fe80::1 128",
                                  "update " + logical, "hook " + logical], (name, events)
            expected = ["string name " + logical + "_6", "string ifname @" + logical,
                        "string proto dhcpv6", "string zone wan", "string extendprefix 1",
                        "string reqprefix 56", "boolean peerdns 0", "call network add_dynamic"] if dynamic else []
            assert events[5:] == expected and (root / "etc/config/network").read_text() == config, (name, events)
            rows.append({"case": name, "ipUpHookCalls": 1, "dynamicAddCalls": int(dynamic), "configUnchanged": True})

        with subprocess.Popen([*base, "/sbin/ubusd"]) as daemon:
            try:
                for _ in range(100):
                    if (root / "var/run/ubus/ubus.sock").is_socket():
                        break
                    time.sleep(0.02)
                with subprocess.Popen([*base, "/usr/bin/ucode", "/server.uc"]) as server:
                    try:
                        for _ in range(100):
                            if (root / "ready").exists():
                                break
                            if server.poll() is not None:
                                raise RuntimeError("native UBUS test objects failed to start")
                            time.sleep(0.02)
                        check("inherited_unset_ipv6", False)
                        check("reconnect_same_configuration", False)
                        check("explicit_auto_ipv6", False, WAN + " option ipv6 'auto'\n" + WAN6)
                        check("explicit_enabled", False, WAN + WAN6 + " option auto '1'\n option disabled '0'\n")
                        check("no_autoipv6_requested", False, AUTOIPV6="")
                        check("missing_wan6", True, WAN)
                        check("other_ppp", True, logical="wan2")
                        check("different_wan_protocol", True, WAN.replace("pppoe", "pptp") + WAN6)
                        check("other_ipv6_protocol", True, WAN + WAN6.replace("dhcpv6", "static"))
                        check("native_ipv6_on_physical_port", True, WAN + WAN6.replace("@wan", "eth0"))
                        check("disabled_explicit", True, WAN + WAN6 + " option disabled '1'\n")
                        check("manual_explicit", True, WAN + WAN6 + " option auto '0'\n")
                        check("unknown_auto_policy", True, WAN + WAN6 + " option auto 'unknown'\n")
                        check("unknown_disabled_policy", True, WAN + WAN6 + " option disabled 'unknown'\n")
                        check("list_auto_policy", True, WAN + WAN6 + " list auto '1'\n")
                        check("malformed_list_device", True, WAN + WAN6.replace("option device", "list device"))
                        check("invalid_configuration", True, "bad syntax\n")
                        check("wrong_section_kind", True, WAN + WAN6.replace("config interface", "config device"))
                        check("user_override_of_AUTOIPV6", True, WAN + " option ipv6 '1'\n" + WAN6)
                        check("runtime_wan_changed", True, runtime={**STATUS, "wan": {"proto": "pptp"}})
                        for name, fields in [("runtime_ifdown", {"autostart": False}),
                                             ("runtime_wrong_device", {"device": "eth1"}),
                                             ("runtime_dynamic", {"dynamic": True}),
                                             ("runtime_missing", {"proto": None}),
                                             ("runtime_wrong_protocol", {"proto": "static"})]:
                            check(name, True, runtime={**STATUS, "wan6": {**STATUS["wan6"], **fields}})
                        check("resolved_ppp_device", False, runtime={
                            **STATUS, "wan6": {**STATUS["wan6"], "device": env["IFNAME"]}})
                        check("owner_awaiting_lease", False, runtime={**STATUS, "wan6": {
                            **STATUS["wan6"], "device": "@wan", "pending": True, "up": False}})
                    finally:
                        server.terminate()
            finally:
                daemon.terminate()
        check("runtime_bus_unavailable", True)
        print(json.dumps({"callbackSha256": digest, "scope": "local native OpenWrt userspace with synthetic interfaces",
                          "cases": rows}, indent=2))


if __name__ == "__main__":
    main()
