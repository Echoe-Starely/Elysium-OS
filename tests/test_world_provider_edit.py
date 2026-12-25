"""Verify provider continuity across ordinary profile edits with released native binaries."""
import argparse
from collections import Counter
from contextlib import contextmanager, ExitStack
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time

from test_world_preconnect_migration import Front, dump, request, run, start


class Subscription(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append(self.path)
        nodes = self.server.available.get(self.path)
        expected_header = self.server.expected_user_agent.get(self.path)
        if expected_header and self.headers.get("User-Agent") != expected_header:
            nodes = None
        self.send_response(403 if nodes is None else 200)
        self.end_headers()
        if nodes is not None:
            self.wfile.write(json.dumps({"proxies": nodes}).encode())

    def log_message(self, *args):
        pass


def serve(stack, server):
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    return start(server)


@contextmanager
def runtime(binaries, config, port):
    profile = config.parent
    helper, core = binaries / "elysium-world-native", binaries / "world-core"
    with tempfile.TemporaryDirectory(dir=profile.parent) as tmp:
        work = Path(tmp)
        settings = work / "boot.json"
        control = work / "ctl.sock"
        run(helper, "prepare-candidate", profile, config, work)
        run(core, "check", settings)
        run(helper, "commit-seeds", profile, work)
        run(helper, "prepare", profile, config, work)
        dump(settings, {**json.loads(settings.read_text()), "listen": f"127.0.0.1:{port}",
                        "control_socket": str(control)})
        proc = subprocess.Popen([core, settings], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

        def ctl(*command):
            return json.loads(run(core, "ctl", control, *command))

        try:
            for _ in range(150):
                if proc.poll() is not None:
                    raise RuntimeError(proc.stderr.read().decode())
                try:
                    ctl("status")
                    break
                except subprocess.CalledProcessError:
                    time.sleep(.02)
            else:
                raise TimeoutError("control socket did not become ready")
            dump(profile.parents[1] / "state.json",
                 {"active": profile.name, "profiles": [{"id": profile.name, "configFile": str(config)}]})
            yield ctl
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            proc.stderr.close()


def exercise(args, root, stack):
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("requires its own network namespace")
    run("ip", "link", "set", "lo", "up")
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=test.invalid", "-keyout", root / "key", "-out", root / "cert")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "cert", root / "key")
    versions = {}
    for marker in ["seed", "refreshed", "latest", "replacement"]:
        front = serve(stack, Front(marker, tls))
        versions[marker] = [front.node("Japan 02"), front.node("Japan 07")]
    http = serve(stack, ThreadingHTTPServer(("127.0.0.1", 0), Subscription))
    http.available, http.requests = {"/wd": versions["seed"]}, []
    http.expected_user_agent = {}
    provider = {"type": "http", "url": f"http://127.0.0.1:{http.server_port}/wd", "path": "nodes.yaml"}
    profile = root / "profiles" / "home"
    profile.mkdir(parents=True)
    a = profile / "native-runtime.json"
    b = profile / "native-runtime.next.json"
    source = {
        "mode": "rule", "external-controller-unix": "/unused",
        "proxies": [{"name": "Webshare", "type": "socks5", "server": "landing.invalid",
                     "port": 1080, "username": "landing-user", "password": "landing-password",
                     "dialer-proxy": "WD"}],
        "proxy-providers": {"wd": provider},
        "proxy-groups": [{"name": "WD", "type": "select", "use": ["wd"]},
                         {"name": "Out", "type": "select", "proxies": ["Webshare", "WD"]}],
        "rules": ["MATCH,Out"],
    }
    dump(a, source)
    dump(b, {**source, "rules": ["DOMAIN,edit.invalid,DIRECT", "MATCH,Out"]})
    with socket.socket() as socket_for_port:
        socket_for_port.bind(("127.0.0.1", 0))
        port = socket_for_port.getsockname()[1]
    stages = []

    def verify(ctl, expected, stage):
        status = ctl("status")
        assert status["mode"] == "rule" and status["selections"]["WD"] == "Japan 07", status["selections"]
        assert status["selections"]["Out"] == "Webshare", status["selections"]
        chained = request(port)
        ctl("select", "Out", "WD")
        single = request(port)
        ctl("select", "Out", "Webshare")
        assert [single, chained] == [expected + ":single", expected + ":webshare"], (stage, single, chained)
        stages.append({"stage": stage, "single": single, "chained": chained, "providerGETs": len(http.requests)})

    with runtime(args.parent, a, port) as ctl:
        ctl("select", "WD", "Japan 07")
        verify(ctl, "seed", "released_boot")
        http.available["/wd"] = versions["refreshed"]
        assert ctl("refresh")["changed"]
        verify(ctl, "refreshed", "released_refresh")
    http.available.clear()
    with runtime(args.parent, b, port) as ctl:
        verify(ctl, "seed", "released_edit_reverts_to_seed")
    with runtime(args.parent, a, port) as ctl:
        verify(ctl, "refreshed", "released_current_at_upgrade")
    assert http.requests == ["/wd", "/wd"], http.requests
    if args.candidate:
        with runtime(args.candidate, b, port) as ctl:
            verify(ctl, "refreshed", "candidate_edit_over_existing_stale_slot")
            assert http.requests == ["/wd", "/wd"], http.requests
            http.available["/wd"] = versions["latest"]
            assert ctl("refresh")["changed"]
            verify(ctl, "latest", "candidate_explicit_refresh")
        http.available.clear()
        for stage in ["candidate_restore_old_yaml", "candidate_reboot"]:
            with runtime(args.candidate, a, port) as ctl:
                verify(ctl, "latest", stage)
        assert http.requests == ["/wd"] * 3, http.requests

        def stored_policies():
            assets = profile / ".native-assets"
            files = {ext: len(list(assets.rglob("policy*." + ext))) for ext in ["json", "lock", "snapshot"]}
            files["resources"] = len(list(assets.rglob("resource-*")))
            files["editDirectories"] = len(list(assets.glob("policy-edit-*")))
            return files

        for cycle in range(4):
            for config in (b, a):
                with runtime(args.candidate, config, port) as ctl:
                    assert ctl("status")["selections"]["WD"] == "Japan 07"
                    assert request(port) == "latest:webshare"
            if cycle == 1:
                warmed = stored_policies()
        final = stored_policies()
        assert warmed == final, (warmed, final)
        assert final["editDirectories"] <= 2, final
        assert http.requests == ["/wd"] * 3, http.requests
        stages.append({"stage": "candidate_repeated_same_edits", "afterTwoCycles": warmed,
                       "afterFourCycles": final, "providerGETs": len(http.requests)})

        # A bounded policy cache may reuse a previously seen configuration.
        # The former occupant could have received a different refresh since.
        with runtime(args.candidate, b, port) as ctl:
            http.available["/wd"] = versions["refreshed"]
            assert ctl("refresh")["changed"]
            assert request(port) == "refreshed:webshare"
        http.available.clear()
        with runtime(args.candidate, a, port) as ctl:
            assert request(port) == "refreshed:webshare"
            http.available["/wd"] = versions["latest"]
            assert ctl("refresh")["changed"]
        http.available.clear()
        with runtime(args.candidate, b, port) as ctl:
            verify(ctl, "latest", "candidate_prior_slot_refreshed_to_different_content")
        with runtime(args.candidate, a, port) as ctl:
            verify(ctl, "latest", "candidate_prior_content_on_return")
        assert http.requests == ["/wd"] * 5, http.requests
        replacement = {**provider, "url": provider["url"] + "-replacement"}
        dump(b, {**source, "proxy-providers": {"wd": replacement}})
        # Upgraded installations may still have a named legacy file on disk.
        # A different subscription that reuses that path must not consume it.
        dump(profile / "nodes.yaml", {"proxies": versions["seed"]})
        with runtime(args.candidate, a, port) as active:
            with tempfile.TemporaryDirectory(dir=profile.parent) as tmp:
                work = Path(tmp)
                helper = args.candidate / "elysium-world-native"
                core = args.candidate / "world-core"
                try:
                    run(helper, "prepare-candidate", profile, b, work)
                    run(core, "check", work / "boot.json")
                except subprocess.CalledProcessError:
                    pass
                else:
                    raise AssertionError("unavailable replacement was accepted with the previous subscription")
            verify(active, "latest", "candidate_failed_replacement_keeps_active")
        assert http.requests == ["/wd"] * 5 + ["/wd-replacement"], http.requests
        http.available["/wd-replacement"] = versions["replacement"]
        with runtime(args.candidate, b, port) as ctl:
            verify(ctl, "replacement", "candidate_changed_provider_same_name_same_path")
        assert http.requests == ["/wd"] * 5 + ["/wd-replacement"] * 2, http.requests

        # Same URL and filenames, different request header and returned account.
        with_header = {**replacement, "header": {"User-Agent": ["World-Changed-Account"]}}
        dump(a, {**source, "proxy-providers": {"wd": with_header}})
        http.expected_user_agent["/wd-replacement"] = "World-Changed-Account"
        http.available["/wd-replacement"] = versions["refreshed"]
        with runtime(args.candidate, a, port) as ctl:
            verify(ctl, "refreshed", "candidate_changed_provider_header_same_url")
        assert http.requests == ["/wd"] * 5 + ["/wd-replacement"] * 3, http.requests

        # One provider refuses the next refresh while another legitimately changes.
        # Give the second provider a different initial and refreshed physical endpoint.
        partial = root / "partial" / "profiles" / "home"
        partial.mkdir(parents=True)
        first, edited = partial / a.name, partial / b.name
        backup_old = serve(stack, Front("backup-seed", tls)).node("Backup 01")
        backup_new = serve(stack, Front("backup-refreshed", tls)).node("Backup 01")
        backup = {**provider, "url": provider["url"] + "-backup", "path": "backup.yaml"}
        groups = [source["proxy-groups"][0], {"name": "Backup", "type": "select", "use": ["backup"]},
                  {"name": "Out", "type": "select", "proxies": ["Webshare", "WD", "Backup"]}]
        partial_source = {**source, "proxy-providers": {"wd": provider, "backup": backup}, "proxy-groups": groups}
        dump(first, partial_source)
        dump(edited, {**partial_source, "rules": ["DOMAIN,edit.invalid,DIRECT", "MATCH,Out"]})
        http.available = {"/wd": versions["seed"], "/wd-backup": [backup_old]}
        previous_gets = len(http.requests)
        with runtime(args.parent, first, port) as ctl:
            ctl("select", "WD", "Japan 07")
            http.available = {"/wd": versions["refreshed"], "/wd-backup": [backup_new]}
            assert ctl("refresh")["changed"]
            verify(ctl, "refreshed", "released_two_providers_refreshed")
            http.available = {"/wd": versions["latest"]}
            update = ctl("refresh")
            assert update["changed"], update
            assert update["providerErrors"] == {"backup": "http_403"}, update
            verify(ctl, "latest", "released_partial_refresh")
            ctl("select", "Out", "Backup")
            assert request(port) == "backup-refreshed:single"
            ctl("select", "Out", "Webshare")
        http.available.clear()
        for stage in ["candidate_partial_refresh_survives_edit", "candidate_partial_refresh_survives_restart"]:
            with runtime(args.candidate, edited, port) as ctl:
                verify(ctl, "latest", stage)
                ctl("select", "Out", "Backup")
                backup_result = request(port)
                assert backup_result == "backup-refreshed:single", backup_result
                ctl("select", "Out", "Webshare")
                stages[-1]["providerReturning403"] = backup_result
        assert Counter(http.requests[previous_gets:]) == {"/wd": 3, "/wd-backup": 3}, http.requests
        # Inactive profile, newly edited source, one failing provider on the first
        # refresh before activation. Record the explicit failure or a complete update.
        index = partial.parents[1] / "state.json"
        dump(index, {"active": None, "profiles": [{"id": partial.name, "configFile": str(edited)}]})
        dump(first, {**partial_source, "rules": ["DOMAIN,different.invalid,DIRECT", "MATCH,Out"]})
        http.available["/wd"] = versions["refreshed"]
        with tempfile.TemporaryDirectory(dir=partial.parent) as tmp:
            work = Path(tmp)
            run(args.candidate / "elysium-world-native", "prepare", partial, first, work)
            result = json.loads(run(args.candidate / "world-core", "refresh-providers-offline", work / "boot.json"))
        assert result["providerErrors"] == {"backup": "http_403"}, result
        if result["changed"]:
            assert "refreshError" not in result
            dump(index, {"active": None, "profiles": [{"id": partial.name, "configFile": str(first)}]})
            expected = "refreshed"
        else:
            assert result.get("refreshError") == "snapshot_unavailable", result
            expected = "latest"
        http.available.clear()
        before_activation = len(http.requests)
        with runtime(args.candidate, first, port) as ctl:
            verify(ctl, expected, "candidate_inactive_edit_then_first_partial_refresh")
            ctl("select", "Out", "Backup")
            backup_result = request(port)
            assert backup_result == "backup-refreshed:single"
            stages[-1].update({"providerReturning403": backup_result, "offlineReceipt": result})
        assert len(http.requests) == before_activation
    hashes = {kind: {name: sha256((path / name).read_bytes()).hexdigest()
                     for name in ["world-core", "elysium-world-native"]}
              for kind, path in [("parent", args.parent), ("candidate", args.candidate)] if path}
    return {"result": "candidate passed" if args.candidate else "released regression reproduced",
            "transport": "isolated loopback TLS/Trojan and chained SOCKS5", "binarySha256": hashes,
            "providerGETs": http.requests, "stages": stages}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, required=True, help="r1233 native binaries")
    parser.add_argument("--candidate", type=Path, help="candidate binaries to verify after reproducing r1233")
    parser.add_argument("--output", type=Path, help="also save the test receipt")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="world-edit-") as temp, ExitStack() as services:
        result = json.dumps(exercise(options, Path(temp), services), indent=2) + "\n"
    if options.output:
        options.output.write_text(result)
    print(result, end="")
