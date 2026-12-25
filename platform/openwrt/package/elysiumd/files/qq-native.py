"""Prepare the private runtime and supervise native QQ, Xvfb and the Chat worker."""
import fcntl
import json
import os
import re
import resource
import selectors
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from contextlib import closing


QQ_UID = 1000  # existing QQ profile owner
WORKER_UID = 10001
APP = Path("/app/napcat")
SHELL = Path("/opt/elysium-qq-shell")
SECRETS = Path("/run/elysium-secrets")
PROFILE = Path("/app/.config/QQ")
HISTORY = Path("/data/elysium-native/chat.sqlite")
STARTUP = Path("/run/elysium-chat-startup/options")


def as_user(uid):
    def drop_privileges():
        os.setgroups([])
        os.setgid(uid)
        os.setuid(uid)
    return drop_privileges


def read_secret(name):
    value = (SECRETS / name).read_text(encoding="ascii").strip()
    if not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("invalid managed credential")
    return value


def configure_as_qq(web, onebot):
    for path in (APP, APP / "config", APP / "plugins"):
        path = Path(path)
        if path.is_symlink():
            raise ValueError("invalid QQ application directory")
        path.mkdir(exist_ok=True)

    for entry in SHELL.iterdir():
        if entry.name != "config":
            link = APP / entry.name
            if link.is_symlink() and link.readlink() == entry:
                continue
            link.symlink_to(entry)
    defaults = APP / "config" / "napcat.json"
    if defaults.is_symlink() or (defaults.exists() and not defaults.is_file()):
        raise ValueError("invalid persisted QQ configuration")
    if not defaults.exists():
        shutil.copyfile(SHELL / "config" / "napcat.json", defaults)

    server = dict(name="elysium", enable=True, host="127.0.0.1", port=3001,
                  messagePostFormat="array", reportSelfMessage=False,
                  enableForcePushEvent=True, token=onebot, heartInterval=30000, debug=False)
    network = dict(httpServers=[], httpSseServers=[], httpClients=[], plugins=[],
                   websocketServers=[server], websocketClients=[])
    configs = {"webui.json": dict(host="127.0.0.1", port=6099, token=web, loginRate=3),
               "onebot11.json": dict(network=network, musicSignUrl="", enableLocalFile2Url=False,
                                     parseMultMsg=False)}
    # Publish the ephemeral configuration as the unprivileged QQ owner.
    for name, contents in configs.items():
        path = APP / "config" / name
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as output:
            try:
                json.dump(contents, output)
                output.flush()
                os.replace(output.name, path)
            finally:
                Path(output.name).unlink(missing_ok=True)


def stop_children(children, grace, *, qq=None, note=None, wait=time.sleep):
    started = time.monotonic()

    def groups_running():
        active = []
        for child in children:
            child.poll()
            # PID 1 also adopts descendants. Reap this group only, retaining
            # the leader's true status if it exits between poll() and waitpid().
            try:
                while True:
                    pid, status = os.waitpid(-child.pid, os.WNOHANG)
                    if not pid:
                        break
                    if pid == child.pid:
                        child.returncode = os.waitstatus_to_exitcode(status)
            except ChildProcessError:
                pass
            try:
                os.killpg(child.pid, 0)
            except ProcessLookupError:
                continue
            active.append(child)
        return active

    def signal_groups(groups, sig):
        for child in groups:
            try:
                os.killpg(child.pid, sig)
            except ProcessLookupError:
                pass

    def wait_until(deadline):
        while (active := groups_running()) and time.monotonic() < deadline:
            wait(0.1)
        return active

    active = groups_running()
    fallback = "none"
    if qq in active:
        # NapCat's main process forwards a shutdown request to its QQ worker.
        # Let that exchange finish before signalling the entire process group.
        qq.terminate()
        signal_groups([child for child in active if child is not qq], signal.SIGTERM)
        active = wait_until(started + min(2, grace))
        if qq in active:
            fallback = "group-term"
            signal_groups([qq], signal.SIGTERM)
    else:
        signal_groups(active, signal.SIGTERM)
    active = wait_until(started + grace)
    if active:
        if qq in active:
            fallback = "group-kill"
        signal_groups(active, signal.SIGKILL)
        wait_until(time.monotonic() + 1)
    if qq is not None:
        elapsed = int((time.monotonic() - started) * 1000)
        note("qq", f"shutdown exit={qq.returncode} fallback={fallback} elapsed-ms={elapsed}")


def saved_account():
    try:
        HISTORY.stat()
    except FileNotFoundError:
        return ""
    except OSError:
        return None
    try:
        with closing(sqlite3.connect(HISTORY.as_uri() + "?mode=ro", uri=True, timeout=0.3)) as history:
            row = history.execute("SELECT last_account FROM qq_session WHERE id=1").fetchone()
    except sqlite3.Error:
        return None
    if row is None:
        return ""
    account = row[0]
    return account if isinstance(account, str) and re.fullmatch(r"[1-9][0-9]{0,19}", account) else None


def startup_options():
    fd = os.open(STARTUP, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, encoding="ascii") as options:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o077:
            raise ValueError("unexpected QQ startup file ownership")
        mode, bound = options.read(64).splitlines()
    if mode not in ("resume", "qr") or bound and not re.fullmatch(r"[1-9][0-9]{0,19}", bound):
        raise ValueError("invalid QQ startup selection")
    return mode, bound


def resume_account(mode, bound):
    if mode != "resume":
        return ""
    # Read the history as its owning worker, even though PID 1 is privileged.
    try:
        result = subprocess.run([sys.executable, "-I", "-B", __file__, "--saved-account"],
                                preexec_fn=as_user(WORKER_UID), capture_output=True,
                                text=True, encoding="ascii", timeout=2)
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return bound or None
    account = result.stdout.strip()
    if result.returncode or (account and not re.fullmatch(r"[1-9][0-9]{0,19}", account)):
        return bound or None
    return account or bound


def new_profile():
    try:
        return not any(PROFILE.iterdir())
    except OSError:
        return False


def install_runtime():
    # Called once in a private writable staging root with no user data attached.
    os.umask(0o022)
    SHELL.mkdir(mode=0o755)
    subprocess.run(["/usr/bin/unzip", "-oq", "/app/NapCat.Shell.zip", "-d", str(SHELL)], check=True)
    for path in ("/opt/QQ/qq", "/usr/bin/Xvfb", "/usr/bin/python3", SHELL / "loadNapCat.js"):
        if not Path(path).is_file():
            raise RuntimeError(f"missing QQ runtime file {path}")
    for path in ("/app", "/.bootstrap"):
        shutil.rmtree(path)
        Path(path).mkdir(mode=0o755)
    # Remove deployment entrypoints and package-manager caches after installation.
    for path in ("/var/cache/apt", "/var/lib/apt/lists", "/var/log/apt", "/root/.cache"):
        if Path(path).is_dir():
            shutil.rmtree(path)
    for path in ("/engine", "/data/elysium-native", "/usr/lib/elysium-browser", "/opt/elysium/firefox"):
        Path(path).mkdir(mode=0o755, parents=True, exist_ok=True)
    for path in ("/browser.tar", "/usr/lib/elysium-browser/worker", "/etc/hosts", "/etc/resolv.conf"):
        target = Path(path)
        target.unlink(missing_ok=True)
        target.touch(mode=0o644)
    Path("/etc/resolv.conf").write_text("nameserver 127.0.0.1\nnameserver ::1\n", encoding="ascii")
    # Match gethostname() and the name used by existing signed-in profiles.
    Path("/etc/hostname").write_text("elysium-chat\n", encoding="ascii")

def stage_login():
    # Only a private staging directory is writable. The QQ profile and account
    # database are never mounted here. Keep the verified base usable on rollback.
    stage = Path("/run/elysium-login-stage")
    module = stage / "napcat.mjs"
    shutil.copyfile(SHELL / "napcat.mjs", module)
    subprocess.run([sys.executable, "-IB", "/usr/lib/elysium-chat/patch-login.py", str(module)], check=True)
    module.chmod(0o644)
    # Preserve all relative distro symlinks and the existing machine IDs. The
    # router publishes its current resolver into the private runtime directory.
    etc = stage / "etc"
    shutil.copytree("/etc", etc, symlinks=True)
    (etc / "resolv.conf").unlink()
    (etc / "resolv.conf").symlink_to("/run/elysium-resolver/resolv.conf")


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        Path("/proc/self/coredump_filter").write_text("0")
    except OSError:
        pass
    stopping = False

    def stop(signum, frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    profile = os.open(PROFILE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    children = []
    started = time.monotonic()
    events = selectors.DefaultSelector()
    observed = set()
    tails = {}

    def note(name, detail):
        elapsed = int((time.monotonic() - started) * 1000)
        print(f"chat-native {elapsed}ms {name} {detail}", file=sys.stderr, flush=True)

    def diagnostics(timeout):
        # Inspect bounded chunks; publish only fixed categories once per child.
        # Vendor logs may contain identifiers, tokens or current QR contents.
        patterns = ((b"no usable sandbox", "sandbox-unavailable"),
                    (b"failed to move to new namespace", "namespace-denied"),
                    (b"operation not permitted", "operation-denied"),
                    (b"permission denied", "access-denied"),
                    (b"read-only file system", "read-only-destination"),
                    (b"cannot open shared object", "library-missing"),
                    (b"failed to compile keymap", "keymap-failed"),
                    (b"cannot establish any listening sockets", "display-in-use"),
                    (b"missing x server", "display-unavailable"),
                    (b"no such file or directory", "file-missing"),
                    (b"modulenotfounderror", "module-missing"),
                    (b"traceback (most recent call last)", "python-error"),
                    (b"address already in use", "address-in-use"))
        for key, _ in events.select(timeout):
            chunk = os.read(key.fd, 8192)
            if not chunk:
                events.unregister(key.fileobj)
                key.fileobj.close()
                continue
            data = tails.get(key.data, b"") + chunk.lower()
            tails[key.data] = data[-32:]
            for marker, category in patterns:
                if marker in data and (key.data, category) not in observed:
                    observed.add((key.data, category))
                    note(key.data, category)

    def start(name, args, uid, home, **login_env):
        env = {**os.environ, "HOME": home, "DISPLAY": ":1", "NAPCAT_WORKDIR": str(APP)}
        env.pop("NAPCAT_QUICK_ACCOUNT", None)
        env.pop("NAPCAT_QUICK_PASSWORD", None)
        env.pop("NAPCAT_QUICK_PASSWORD_MD5", None)
        env.update(login_env)
        process = subprocess.Popen(
            args, cwd=APP, env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            start_new_session=True, user=uid, group=uid, extra_groups=[])
        children.append(process)
        events.register(process.stderr, selectors.EVENT_READ, name)
        note(name, "started")
        return process

    try:
        # Carry QQ's own login database and device identity across launches,
        # and allow only one active owner of the original profile directory.
        fcntl.flock(profile, fcntl.LOCK_EX | fcntl.LOCK_NB)
        mode, bound = startup_options()
        web, onebot = read_secret("web-token"), read_secret("onebot-token")
        os.chown("/app", QQ_UID, QQ_UID)
        os.chown("/app/.config", QQ_UID, QQ_UID)
        pid = os.fork()
        if pid == 0:
            try:
                as_user(QQ_UID)()
                configure_as_qq(web, onebot)
            except Exception:
                os._exit(1)
            os._exit(0)
        if os.waitpid(pid, 0)[1]:
            raise RuntimeError("could not initialize QQ configuration")
        display_socket = Path("/tmp/.X11-unix/X1")
        display_socket.unlink(missing_ok=True)
        Path("/tmp/.X1-lock").unlink(missing_ok=True)
        display = start("display", ["Xvfb", ":1", "-screen", "0", "1080x760x16",
                         "-nolisten", "tcp", "+extension", "GLX", "+render"], QQ_UID, "/app")
        display_deadline = time.monotonic() + 10
        while time.monotonic() < display_deadline:
            if display_socket.is_socket():
                break
            if stopping or display.poll() is not None:
                diagnostics(0)
                note("display", f"exit={display.returncode}")
                return 1
            diagnostics(0.1)
        else:
            note("display", "not-ready")
            return 1
        note("display", "ready")
        account = resume_account(mode, bound)
        # Only skip native account discovery when both sources confirm a first login.
        if mode == "resume" and account == "" and new_profile():
            mode = "qr"
        # NapCat's argument and WebUI startup paths are mutually exclusive.
        # The supported environment value survives QQ re-exec if argv is lost.
        qq_args = ["/opt/QQ/qq", "-q", account] if account else ["/opt/QQ/qq"]
        qq_env = {"ELYSIUM_CHAT_LOGIN_MODE": mode}
        if account:
            qq_env["NAPCAT_QUICK_ACCOUNT"] = account
        qq = start("qq", qq_args, QQ_UID, "/app", **qq_env)
        worker = start("worker", [sys.executable, "-I", "-B", "/usr/lib/elysium-chat/worker.py"], WORKER_UID,
                       "/data/elysium-native", ELYSIUM_CHAT_LOGIN_MODE=mode)
        while not stopping:
            diagnostics(0.25)
            for name, process in (("display", display), ("qq", qq), ("worker", worker)):
                if process.poll() is not None:
                    diagnostics(0)
                    note(name, f"exit={process.returncode}")
                    if (not stopping and name == "worker" and process.returncode == 75
                            and os.environ.get("ELYSIUM_CHAT_RESTART_ON_QR_STALL") == "1"):
                        return 75
                    return 1
        return 0
    finally:
        # QQ may need its display while closing the persistent profile. The
        # supervisor bounds the total graceful shutdown time.
        stop_children(children[1:], 10, qq=children[1] if len(children) > 1 else None,
                      note=note, wait=diagnostics)
        stop_children(children[:1], 1)
        events.close()
        os.close(profile)


if __name__ == "__main__":
    if sys.argv[1:] == ["--install"]:
        install_runtime()
    elif sys.argv[1:] == ["--stage-login"]:
        stage_login()
    elif sys.argv[1:] == ["--saved-account"]:
        account = saved_account()
        if account is None:
            sys.exit(1)
        print(account)
    else:
        sys.exit(main())
