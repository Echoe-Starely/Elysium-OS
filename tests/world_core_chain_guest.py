"""Chain latency experiments. Executed only from the NIC-less browser guest."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import socket
import ssl
import statistics
import subprocess
import sys
import time

import lab
import web as w


def segments():
    """Move the original landing and site onto two separate routed veth links."""
    landing_ms, site_ms = map(int, Path("/inner-rtts").read_text().split())
    for name in ("landing-ns", "site-ns"):
        lab.run("ip", "netns", "add", name)
        lab.run("ip", "-n", name, "link", "set", "lo", "up")
    for left, right, a, b, net, ms in (
        ("peer", "landing-ns", "toexit", "tofront", 3, landing_ms),
        ("landing-ns", "site-ns", "tosite", "fromexit", 4, site_ms),
    ):
        lab.run("ip", "link", "add", a, "type", "veth", "peer", "name", b)
        for ns, iface, last in ((left, a, 1), (right, b, 2)):
            lab.run("ip", "link", "set", iface, "netns", ns)
            lab.run("ip", "-n", ns, "address", "add", f"10.74.{net}.{last}/24", "dev", iface)
            lab.run("ip", "-n", ns, "link", "set", iface, "up")
            if ms:
                lab.run(*w.ns(ns, "tc", "qdisc", "replace", "dev", iface, "root", "netem",
                              "delay", f"{ms/2:g}ms", "limit", "4096"))
        lab.run("ip", "-n", right, "route", "add", "default", "via", f"10.74.{net}.1")
        probe = subprocess.check_output(w.ns(left, "busybox", "ping", "-c", "4", "-W", "3",
                                             f"10.74.{net}.2"), text=True)
        observed = [float(n) for n in re.findall(r"time[=<]([.\d]+) ms", probe)]
        assert len(observed) == 4 and ms - 5 <= statistics.median(observed) <= ms + 25, observed
        print("SEGMENT_RTT", left, right, json.dumps(observed), flush=True)
    for ns, addr in (("landing-ns", w.LANDING), ("site-ns", w.ORIGIN)):
        lab.run("ip", "-n", "peer", "addr", "del", addr + "/32", "dev", "peer0")
        lab.run("ip", "-n", ns, "addr", "add", addr + "/32", "dev", "lo")
        lab.run("ip", "-n", "peer", "route", "add", addr + "/32", "via", "10.74.3.2")
        lab.run("ip", "route", "add", addr + "/32", "via", "10.73.2.2")
    lab.run("ip", "-n", "landing-ns", "route", "add", w.ORIGIN + "/32", "via", "10.74.4.2")
    for ns in ("peer", "landing-ns"):
        lab.run(*w.ns(ns, sys.executable, "-c", "open('/proc/sys/net/ipv4/ip_forward','w').write('1')"))


def host(proto, variant, i):
    return f"{variant}-{proto}-{i}.world.test"


def variants(proto):
    base = ["front", "cold", "primed", "hit", "idle"]
    return base + (["overlap"] if proto == "hysteria2" else [])


def resolve_at_front(count):
    names = {w.ORIGIN: w.ORIGIN, "prime.world.test": w.ORIGIN, "offline.world.test": w.ORIGIN}
    for p in w.FRONTS:
        for i in range(count):
            for case in variants(p) + ["udp-on", "udp-off", "idle5", "idle15", "idle30", "idle60", "expired",
                                       "peer-close", "silent", "after-silent"]:
                name = host(p, case, i)
                for prefix in ("", "style-", "image-", "cold-"):
                    names[prefix + name] = w.ORIGIN
    for proto in w.FRONTS:
        path = Path(f"/tmp/{proto}.server")
        conf = json.loads(path.read_text())
        conf["dns"] = {"servers": [{"type": "hosts", "tag": "lab-hosts",
                                    "predefined": {n: [ip] for n, ip in names.items() if n != w.ORIGIN}}]}
        conf["outbounds"][0]["domain_resolver"] = {"server": "lab-hosts", "strategy": "ipv4_only"}
        path.write_text(json.dumps(conf))
    return names


def event_count(role):
    if not lab.EVENTS.exists():
        return 0
    return sum(1 for line in lab.EVENTS.read_text().splitlines() if json.loads(line)[0] == role)


def standby_counters():
    return json.loads(w.ctl("status")).get("diagnostics", {}).get("preconnect", {})


def profile(proto, variant, sequence):
    managed = json.loads(Path("/tmp/managed").read_text())
    base = json.loads(Path(f"/tmp/{proto}-pass.json").read_text())
    if variant == "front":
        base["proxies"] = base["proxies"][:1]
        base["proxy-groups"][0]["proxies"] = ["front"]
    if variant in ("hit", "idle"):
        base["elysium-socks5-preconnect"] = True
    source = Path(f"/tmp/settings-{sequence}.profile")
    source.write_text(json.dumps(base))
    managed.update(profiles={"active": str(source)}, active="active", connect_timeout_ms=8000,
                   fake_ip_state="/tmp/wctl/stable.map")
    conf = Path(f"/tmp/settings-{sequence}.json")
    conf.write_text(json.dumps(managed))
    return str(conf)


def start_core(stack, proto, variant, sequence, experiments=False):
    log = f"core-{sequence}"
    env = {**os.environ, "WORLD_CORE_TIMING": "1",
           "WORLD_CORE_HY2_OVERLAP": str(int(variant == "overlap" or experiments)),
           "WORLD_CORE_UDP_REJECT_CACHE": str(int(variant == "udp-on" or experiments))}
    config = profile(proto, variant, sequence)
    # The fixture terminates each core so no authenticated front/session is inherited.
    Path(lab.SOCKET).unlink(missing_ok=True)
    Path(lab.SOCKET + ".state.json").unlink(missing_ok=True)
    p = w.spawn(stack, "/world-core", config, label=log, env=env)
    w.wait(Path(lab.SOCKET).exists, 8, "new controller", p)
    w.ctl("status")
    return p, Path("/tmp/" + log + ".log")


def trace(path, offset=0):
    with path.open("rb") as f:
        f.seek(offset)
        return [s for s in f.read().decode(errors="replace").splitlines() if "dial-timing " in s]


def prime_tls(ipv4=False, source=None):
    ctx = ssl.create_default_context(cafile="/ca.pem")
    name = "prime.world.test"
    target = socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0] if ipv4 else name
    with ctx.wrap_socket(socket.create_connection((target, 443), timeout=8,
                         source_address=(source, 0) if source else None),
                         server_hostname="prime.world.test") as c:
        c.sendall(b"GET /warm.html HTTP/1.1\r\nHost: prime.world.test\r\nConnection: close\r\n\r\n")
        assert b"200 OK" in c.recv(512)


def navigate(dev, name, revisit):
    url = f"https://{name}/index.html?visit={int(revisit)}"
    result = dev.rpc("Page.navigate", url=url)
    if result.get("errorText"):
        raise RuntimeError(result["errorText"])
    w.wait(lambda: dev.js("location.href===" + json.dumps(url) + " && document.readyState==='complete' && "
                         "performance.getEntriesByName('first-contentful-paint').length > 0"),
           25, "H2 page first content")
    # Delivery of the paint observer can trail paint itself. Its timestamp still starts at navigation.
    w.wait(lambda: dev.js("window.fixtureLCP>0"), 3, "main content paint")
    record = dev.js("""(() => {const n=performance.getEntriesByType('navigation')[0];
      return {protocol:n.nextHopProtocol,ttfb:n.responseStart,load:n.loadEventEnd,
        fcp:performance.getEntriesByName('first-contentful-paint')[0].startTime,
        lcp:window.fixtureLCP||null, image:document.querySelector('img')?.naturalWidth,
        title:document.querySelector('h1')?.textContent,
        resources:performance.getEntriesByType('resource').filter(r=>r.name.startsWith('https:'))
          .map(r=>({host:new URL(r.name).hostname, protocol:r.nextHopProtocol,end:r.responseEnd}))};})()""")
    assert record["protocol"] == "h2" and record["image"] == 320 and record["title"] == "World fixture ready", record
    assert {x["host"] for x in record["resources"]} == {"style-" + name, "image-" + name}, record
    assert all(x["protocol"] == "h2" for x in record["resources"]), record
    return record


def launch_browser(stack, names):
    flags = [arg for arg in w.chrome_flags(1) if not arg.startswith("--origin-to-force-quic-on=")]
    allowed = [n + ":8443" for n in names if n != w.ORIGIN]
    allowed.extend(f"h3-proof-{p}.world.test:443" for p in w.FRONTS)
    flags.insert(-1, "--origin-to-force-quic-on=" + ",".join(allowed))
    w.spawn(stack, *w.ns("client", *flags), label="chrome", env=w.CHROME_ENV)
    lab.run(*w.ns("client", sys.executable, "/web.py", "ready"), timeout=100)


def client_page(name, revisit=False):
    result = subprocess.check_output(w.ns("client", sys.executable, __file__, "visit", name, str(int(revisit))),
                                     text=True, timeout=40)
    return json.loads(result)


def idle_record(proto, case, seconds, sample):
    """A fresh H2 document after genuine inactivity. Inspect the spare at the remote SOCKS endpoint."""
    lifetime = int(Path("/expected-standby-ms").read_text()) / 1000
    name = host(proto, case, sample)
    closed_peer = case == "peer-close"
    silent = case == "silent"
    with ExitStack() as ops:
        _, log = start_core(ops, proto, "hit", name)
        counters = standby_counters()
        negotiates = "methodReady" in counters
        silent_preparation = silent and negotiates
        if closed_peer or silent:
            marker = Path("/tmp/silent-unused" if silent else "/tmp/close-unused")
            marker.write_text("prime" if silent_preparation else "")
            ops.callback(marker.unlink, missing_ok=True)
        renewal_seconds = 55 if "renewalStarted" in counters else 0
        if case == "expired":
            seconds = max(seconds, lifetime + renewal_seconds + 6)
        roles = ("landing", "landing-data", "landing-auth", "landing-unused-close",
                 "landing-silent", "silent-greeting-only", "silent-unexpected-data")
        event_start = len(lab.EVENTS.read_text().splitlines())
        def wire_delta():
            events = [json.loads(line) for line in lab.EVENTS.read_text().splitlines()[event_start:]]
            opened = {key for role, key, _ in events if role == "landing"}
            return {role: sum(tag == role and key in opened for tag, key, _ in events) for role in roles}
        lab.run(*w.ns("client", sys.executable, __file__, "prime"))
        if silent_preparation:
            w.wait(lambda: standby_counters()["prepareTimeout"] == 1 and wire_delta()["silent-greeting-only"] == 1,
                   8, "unanswered speculative method was closed before authentication")
        else:
            w.wait(lambda: wire_delta()["landing"] == 2 and "standby-ready" in log.read_text(),
                   5, "one authenticated prime and one unused spare")
        start = time.monotonic()
        first_close = None
        while time.monotonic() - start < seconds:
            if first_close is None and wire_delta()["landing-unused-close"]:
                first_close = round(1000 * (time.monotonic() - start))
            time.sleep(.1)
        delta = wire_delta()
        renewed = bool(renewal_seconds and seconds > lifetime)
        assert delta["landing"] == 2 + int(renewed) and delta["landing-auth"] == 1, delta
        assert delta["landing-data"] == (delta["landing"] if negotiates else 1), delta
        still_open = seconds < lifetime + renewal_seconds and not (closed_peer or silent_preparation)
        expected_hit = still_open and not silent
        assert delta["landing-unused-close"] == int(renewed) + int(not still_open), (case, delta)
        f = log.stat().st_size
        page = client_page(name)
        timings = trace(log, f)
        ok = [s for s in timings if "transport=tcp" in s and "result=ok" in s]
        assert len(ok) == 3 and ("standby=hit" in ok[0]) == expected_hit, (name, ok)
        if silent and still_open:
            assert "stale-standby-redial" in ok[0], ok[0]
            assert wire_delta()["silent-greeting-only"] == 1 and not wire_delta()["silent-unexpected-data"]
            time.sleep(5)
            offset = log.stat().st_size
            after = client_page(host(proto, "after-silent", sample))
            after["timing"] = trace(log, offset)
            first_dial = next(t for t in after["timing"] if "transport=tcp" in t and "result=ok" in t)
            assert "standby=miss" in first_dial and "stale-standby-redial" not in first_dial, first_dial
            assert wire_delta()["landing-silent"] == 1
            page["after_silent"] = after
        if silent_preparation:
            assert "stale-standby-redial" not in ok[0] and wire_delta()["landing-silent"] == 1
            assert wire_delta()["silent-greeting-only"] == 1 and not wire_delta()["silent-unexpected-data"]
        print("CHAIN_IDLE", json.dumps(dict(front=proto, case=case, seconds=seconds, sample=sample,
              hold_ms=min(seconds*1000, first_close if first_close is not None else seconds*1000),
              before_navigation=delta, document_hit=expected_hit, timing=timings, **page)), flush=True)


def parked_auth_fault(proto, mode):
    """A landing which accepts a raw lease but drops idle pre-negotiated sessions."""
    with ExitStack() as ops:
        _, log = start_core(ops, proto, "hit", "parked-auth-" + mode)
        if "methodReady" not in standby_counters():
            return
        marker = Path("/tmp/parked-auth-fault")
        marker.write_text(mode)
        ops.callback(marker.unlink, missing_ok=True)
        prime = w.ns("client", sys.executable, __file__, "prime")
        beginning = {role: event_count(role) for role in ("landing", "landing-auth", "tcp-route", "parked-auth-fault")}
        lab.run(*prime)
        w.wait(lambda: standby_counters()["methodReady"] == 1, 5, "pre-negotiated spare")
        time.sleep(1.5)
        offset = log.stat().st_size
        failed = subprocess.run(prime, capture_output=True, timeout=15)
        assert failed.returncode != 0
        w.wait(lambda: standby_counters()["stale"] == 1 and trace(log, offset), 3,
               "transport failure shortened this path")
        timing = trace(log, offset)
        assert len(timing) == 1 and "standby=claimed" in timing[0] and "last=socks-auth" in timing[0], timing
        before = {role: event_count(role) - count for role, count in beginning.items()}
        assert before == {"landing":2, "landing-auth":2, "tcp-route":1, "parked-auth-fault":1}, before
        # A later cold request prepares a raw lease. It can be parked without
        # starting the landing's authentication timer.
        lab.run(*prime)
        w.wait(lambda: standby_counters()["ready"] == 2, 5, "short raw spare")
        time.sleep(1.2)
        lab.run(*prime)
        recovered = standby_counters()
        assert recovered["hit"] == 1 and recovered["methodReady"] == 1, recovered
        assert event_count("parked-auth-fault") - beginning["parked-auth-fault"] == 1
        print("CHAIN_IDLE", json.dumps(dict(front=proto, case="parked-auth-" + mode,
              failed_timing=timing, before_recovery=before, recovered=recovered)), flush=True)


def idle_outage(proto, front, baseline):
    with ExitStack() as ops:
        _, log = start_core(ops, proto, "hit", "aged-front-loss-" + proto)
        lab.run(*w.ns("client", sys.executable, __file__, "prime"))
        w.wait(lambda: "standby-ready" in log.read_text(), 5, "prepared spare before outage")
        time.sleep(5)
        lab.kill(front)
        lab.run(*w.ns("client", sys.executable, __file__, "idle-outage-probe"), timeout=30)
        assert w.wire("peer") == baseline
        print("CHAIN_LOSS", json.dumps(dict(front=proto, before=baseline, after=w.wire("peer"),
              seconds_since_ready=5, failures_checked=["hostname-tls", "literal-tls"], timing=trace(log))), flush=True)


def two_clients(proto):
    with ExitStack() as ops:
        start_core(ops, proto, "hit", "fair-share-" + proto)
        def counters():
            return json.loads(w.ctl("status")).get("diagnostics", {}).get("preconnect", {})
        if "replaced" not in counters():
            assert int(Path("/expected-standby-ms").read_text()) <= 2200, "missing ownership replacement counters"
            return  # Archived r1226 has no long-window replacement feature.
        lab.run("ip", "-n", "client", "addr", "add", "10.73.1.22/24", "dev", "client0")
        ops.callback(lab.run, "ip", "-n", "client", "addr", "del", "10.73.1.22/24", "dev", "client0")
        def visit(address):
            lab.run(*w.ns("client", sys.executable, __file__, "prime4", address))
        first, second = "10.73.1.2", "10.73.1.22"
        visit(first)
        w.wait(lambda: counters()["ready"] == 1, 5, "A's standby ready")
        started = time.monotonic()
        visit(second)
        early = counters()
        assert early["replaced"] == 0 and early["hit"] == 0, early
        time.sleep(max(0, started + 3 - time.monotonic()))
        visit(second)
        w.wait(lambda: counters()["ready"] == 2, 5, "B's own new standby")
        moved = counters()
        assert moved["replaced"] == 1 and moved["hit"] == 0, moved
        visit(first)
        assert counters()["hit"] == 0 and counters()["replaced"] == 1
        visit(second)
        end = counters()
        assert end["hit"] == 1 and end["replaced"] == 1
        print("CHAIN_FAIR", json.dumps(dict(front=proto, early=early, after_replace=moved, after_claim=end)), flush=True)


def frame_record(proto, variant, i):
    name = host(proto, variant, i)
    with ExitStack() as operations:
        _, log = start_core(operations, proto, variant, f"{proto}-{variant}-{i}")
        preflight = None
        if variant in ("primed", "hit", "idle"):
            connections, methods = event_count("landing"), event_count("method")
            authentications = event_count("landing-auth")
            received = event_count("landing-data")
            lab.run(*w.ns("client", sys.executable, __file__, "prime"))
            if variant in ("hit", "idle"):
                w.wait(lambda: event_count("landing") >= connections + 2 and "standby-ready" in log.read_text(),
                       5, "ready idle stream")
                preflight = {
                    "accepted": event_count("landing") - connections,
                    "sockets_with_data": event_count("landing-data") - received,
                    "method_greetings": event_count("method") - methods,
                    "authentications": event_count("landing-auth") - authentications,
                }
                greetings = 2 if "methodReady" in standby_counters() else 1
                assert preflight == {"accepted": 2, "sockets_with_data": greetings,
                                     "method_greetings": greetings, "authentications": 1}, preflight
                if variant == "idle":
                    # The old single lease expires here. A new binary can
                    # instead supply one unauthenticated replacement.
                    started = time.monotonic()
                    time.sleep(int(Path("/expected-standby-ms").read_text()) / 1000 + .5)
                    renewed = "renewalStarted" in standby_counters()
                    if renewed:
                        w.wait(lambda: standby_counters()["renewalReady"] == 1, 6, "bounded renewal ready")
                    preflight["renewed"] = renewed
                    preflight["post_ready_wait_ms"] = round(1000 * (time.monotonic() - started))
        offset = log.stat().st_size
        record = client_page(name)
        first = trace(log, offset)
        successes = [row for row in first if "transport=tcp" in row and "result=ok" in row]
        if first:  # Historical binaries used by chain-smoke may not have stage telemetry.
            assert len(successes) == 3, ("expected a fresh TCP dial for each H2 origin", first)
        if variant == "hit":
            # The document completes its TCP dial before the HTML can request its two asset origins.
            assert successes and "standby=hit" in successes[0], (variant, first, log.read_text()[-2500:])
            record["prime_and_standby_before_navigation"] = preflight
        elif variant == "idle":
            expected = "standby=hit" if preflight["renewed"] else "standby=miss"
            assert successes and expected in successes[0], (variant, first)
            record["prime_and_standby_before_navigation"] = preflight
        else:
            assert not any("standby=hit" in row for row in first)
        record["timing"] = first
        if variant == "cold":
            offset = log.stat().st_size
            record["second"] = client_page(name, True)
            record["second"]["timing"] = trace(log, offset)
        print("CHAIN_PAGE", json.dumps(dict(front=proto, case=variant, sample=i, **record)), flush=True)


def udp_probe():
    with socket.socket(type=socket.SOCK_DGRAM) as probe:
        probe.sendto(bytes.fromhex("c000000001") + bytes(1195), ("warm-cap.world.test", 443))


def udp_record(proto, variant, i):
    with ExitStack() as ops:
        _, log = start_core(ops, proto, variant, f"{variant}-{proto}-{i}")
        before = event_count("associate")
        lab.run(*w.ns("client", sys.executable, __file__, "udp-probe"))
        w.wait(lambda: event_count("associate") > before, 8, "calibration ASSOCIATE")
        last_stage = "udp-cache-record" if variant == "udp-on" else "socks-associate"
        w.wait(lambda: any("result=error" in row and f"last={last_stage}" in row for row in trace(log)),
               3, "received SOCKS command-not-supported reply")
        initial = event_count("associate")
        record = w.browser_case(host(proto, variant, i))
        count = event_count("associate") - initial
        assert record["observed_udp443"] > 0, record
        assert (count == 0 if variant == "udp-on" else count > 0), (variant, count, log.read_text()[-2000:])
        record["new_origin"] = w.browser_case("cold-" + host(proto, variant, i), cold=True)
        record["new_origin"]["landing_associates"] = event_count("associate") - initial - count
        assert record["new_origin"]["observed_udp443"] > 0, record["new_origin"]
        if variant == "udp-on":
            assert record["new_origin"]["landing_associates"] == 0
        print("CHAIN_UDP", json.dumps(dict(front=proto, case=variant, sample=i, landing_associates=count,
                                           timing=trace(log), **record)), flush=True)


def wire_control(probe_udp=False):
    w.arm_witness()
    if probe_udp:
        # Both TCP canaries and a direct datagram echo must work before protecting the client.
        lab.run(*w.ns("client", sys.executable, "/web.py", "canaries"))
    else:
        check = "import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=4).close()"
        for dst, port in ((w.LANDING, lab.EXIT_PORT), (w.ORIGIN, 443)):
            lab.run(*w.ns("client", sys.executable, "-c", check, dst, port))
        time.sleep(.4)
    counters = w.wire("peer")
    assert counters["bypass_exit"] > 0 and counters["bypass_target"] > 0, counters
    return counters


def outage(proto, baseline):
    with ExitStack() as ops:
        front = w.spawn(ops, *w.ns("peer", "/sing-box", "run", "-c", f"/tmp/{proto}.server"), label=proto)
        _, log = start_core(ops, proto, "hit", f"loss-{proto}", experiments=True)
        time.sleep(.4)
        # The same synthetic landing, accepting UDP, must carry an actual successful browser H3 request.
        lab.run(*w.ns("client", sys.executable, "/web.py", "h3-check", proto), timeout=35)
        for marker in ("loss-go", "loss-ready"):
            (w.ROOT / marker).unlink(missing_ok=True)
        probe = w.spawn(ops, *w.ns("client", sys.executable, "/web.py", "loss-probe"), label=proto + "-loss")
        w.wait((w.ROOT / "loss-ready").exists, 40, "live TCP+UDP", probe)
        # Ensure a fresh standby exists when the front dies, even if an earlier one has expired.
        # The controls explicitly use IPv4; allow their per-client standby to expire before priming.
        time.sleep(int(Path("/expected-standby-ms").read_text()) / 1000 + .5)
        ready = log.read_text().count("standby-ready")
        lab.run(*w.ns("client", sys.executable, __file__, "prime4"))
        w.wait(lambda: log.read_text().count("standby-ready") > ready, 5, "warm connection before fault")
        lab.kill(front)
        (w.ROOT / "loss-go").touch()
        assert probe.wait(timeout=40) == 0
        after = w.wire("peer")
        assert baseline == after, (proto, after, baseline)
        print("CHAIN_LOSS", json.dumps(dict(front=proto, before=baseline, after=after, standby_ready=True,
                                            healthy_browser_protocol="h3",
                                            overlap_enabled=True, cache_enabled=True, timing=trace(log))), flush=True)


def run(stack, mode, count):
    segments()
    w.config_files()
    names = resolve_at_front(count)
    Path("/etc/netns/client/hosts").write_text("127.0.0.1 localhost\n")
    if mode == "chain-loss":
        # A buggy direct dial in the router must be able to resolve and reach the hostname as well as the IP.
        # The client gets its own /etc/hosts above and still has to use the transparent Fake-IP DNS path.
        with Path("/etc/hosts").open("a") as hosts:
            hosts.write(f"{w.ORIGIN} offline.world.test\n")
        assert socket.gethostbyname("offline.world.test") == w.ORIGIN
    fronts = [Path("/front-filter").read_text()] if Path("/front-filter").exists() else w.FRONTS
    Path("/tmp/udp-mode").write_text("reject" if mode == "udp-cache" else "pass")
    landing = w.spawn(stack, *w.ns("landing-ns", sys.executable, "/web.py", "landing"), label="landing")
    w.wait(Path("/tmp/landing-up").exists, 10, "landing", landing)
    if mode in ("udp-cache", "chain-loss"):
        http = w.spawn(stack, *w.ns("site-ns", sys.executable, "/web.py", "http"), label="http")
        w.wait(Path("/tmp/http-up").exists, 10, "HTTP/1 and UDP echo", http)
        w.spawn(stack, *w.ns("site-ns", "/h3-origin", w.ORIGIN + ":443", "/server.pem", "/server.key", str(w.SITE)),
                label="quic")
    else:
        w.spawn(stack, *w.ns("site-ns", "/chain-origin", w.ORIGIN + ":443"), label="http")
        time.sleep(.3)
    baseline = wire_control(probe_udp=mode == "chain-loss")
    if mode != "chain-attribution":
        launch_browser(stack, names)
    lab.run("sh", "/transparent.sh", "start", "lan0", "18101", "1853")
    Path("/tmp/using-gate").touch()
    for proto in fronts:
        if mode == "chain-loss":
            outage(proto, baseline)
            continue
        with ExitStack() as group:
            front = w.spawn(group, *w.ns("peer", "/sing-box", "run", "-c", f"/tmp/{proto}.server"), label=proto)
            time.sleep(.4)
            assert front.poll() is None
            if mode == "chain-attribution":
                import paths
                paths.run(group, proto)
                assert w.wire("peer") == baseline
                continue
            if mode == "chain-idle":
                cases = [("idle5", 5), ("idle15", 15), ("idle30", 30)]
                if not Path("/idle-faults-only").exists():
                    for i in range(count):
                        for case, seconds in cases[i % 3:] + cases[:i % 3]:
                            idle_record(proto, case, seconds, i)
                    idle_record(proto, "idle60", 60, 0)
                    idle_record(proto, "expired", 38, 0)
                for case, seconds in [("peer-close", 5), ("silent", 5)]:
                    idle_record(proto, case, seconds, 0)
                for failure in ("eof", "silence"):
                    parked_auth_fault(proto, failure)
                assert w.wire("peer") == baseline
                two_clients(proto)
                idle_outage(proto, front, baseline)
                continue
            cases = ["udp-off", "udp-on"] if mode == "udp-cache" else variants(proto)
            if mode == "chain-smoke":
                cases = ["front", "cold"]
            for i in range(count):
                # Rotate order so one feature does not always run first.
                pivot = i % len(cases)
                for case in cases[pivot:] + cases[:pivot]:
                    if mode == "udp-cache":
                        udp_record(proto, case, i)
                    else:
                        frame_record(proto, case, i)
            assert w.wire("peer") == baseline, (proto, w.wire("peer"), baseline)
    print("CHAIN_WITNESS", json.dumps(dict(before=baseline, after=w.wire("peer"))), flush=True)


if __name__ == "__main__":
    cmd, *args = sys.argv[1:]
    if cmd == "visit":
        dev = w.DevTools(w.tabs()[0]["webSocketDebuggerUrl"])
        try:
            dev.rpc("Network.enable")
            dev.rpc("Network.setCacheDisabled", cacheDisabled=True)
            print(json.dumps(navigate(dev, args[0], args[1] == "1")))
        finally:
            dev.close()
    elif cmd in ("prime", "prime4"):
        prime_tls(ipv4=cmd == "prime4", source=args[0] if args else None)
    elif cmd == "idle-outage-probe":
        tls = ssl.create_default_context(cafile="/ca.pem")
        for target in ("prime.world.test", w.ORIGIN):
            try:
                with socket.create_connection((target, 443), timeout=8) as raw:
                    with tls.wrap_socket(raw, server_hostname="prime.world.test"):
                        raise RuntimeError("Unexpected origin TLS handshake while front offline")
            except ssl.SSLCertVerificationError:
                raise
            except OSError:
                pass
    elif cmd == "udp-probe":
        udp_probe()
