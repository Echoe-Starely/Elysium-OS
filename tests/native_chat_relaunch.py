"""Check the native supervisor exit contract and the installed service's response."""
import importlib.util
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
from unittest import mock


def check_worker_exit(source):
    spec = importlib.util.spec_from_file_location("qq_native", source)
    qq = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(qq)
    handlers = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    with tempfile.TemporaryDirectory() as temp:
        private = Path(temp)
        (private / "tmp/.X11-unix").mkdir(parents=True)
        for allow, terminating, expected in (("1", False, 75), ("0", False, 1), ("1", True, 1)):
            children = [mock.Mock(returncode=None), mock.Mock(returncode=None), mock.Mock(returncode=75)]
            for child in children[:2]:
                child.poll.return_value = None
            def worker_status():
                if terminating:
                    signal.raise_signal(signal.SIGTERM)
                return 75
            children[2].poll.side_effect = worker_status
            selector = mock.Mock()
            selector.select.return_value = []
            # Redirect the supervisor's fixed display path into a synthetic tree.
            with socket.socket(socket.AF_UNIX) as display:
                display.bind(str(private / "tmp/.X11-unix/fixture"))
                def local_path(value):
                    if value == "/tmp/.X11-unix/X1":
                        return mock.Mock(unlink=lambda **kwargs: None, is_socket=lambda: True)
                    return private / value.lstrip("/")
                try:
                    with mock.patch.multiple(qq, PROFILE=private, Path=local_path, startup_options=lambda: ("resume", ""),
                                             read_secret=lambda key: "f" * 64, resume_account=lambda *args: "",
                                             stop_children=mock.DEFAULT) as patches, \
                         mock.patch.object(qq.os, "chown"), mock.patch.object(qq.os, "fork", return_value=888), \
                         mock.patch.object(qq.os, "waitpid", return_value=(888, 0)), \
                         mock.patch.object(qq.selectors, "DefaultSelector", return_value=selector), \
                         mock.patch.object(qq.subprocess, "Popen", side_effect=children), \
                         mock.patch.dict(os.environ, ELYSIUM_CHAT_RESTART_ON_QR_STALL=allow):
                        assert qq.main() == expected
                        assert patches["stop_children"].call_args_list == [
                            mock.call(children[1:], 10, qq=children[1], note=mock.ANY, wait=mock.ANY),
                            mock.call(children[:1], 1),
                        ]
                finally:
                    for sig, handler in handlers.items():
                        signal.signal(sig, handler)
            (private / "tmp/.X11-unix/fixture").unlink()


def wait_for(test, process):
    deadline = time.monotonic() + 8
    while not test():
        assert process.poll() is None, "service exited during startup"
        if time.monotonic() >= deadline:
            raise AssertionError("service did not reach expected state")
        time.sleep(.03)


def check_service(root):
    tmp = root / "tmp"
    ipc = tmp / "run/elysium-chat/control.sock"
    state = tmp / "run/elysium-chat-state"
    log = tmp / "fixture-launches"
    closed = root / "mnt/elysium-data/applications/elysium.chat/qq-runtime/qq/fixture-graceful"
    for condition in ("retry", "stop-request", "shutdown-request"):
        (state / "stop-request").unlink(missing_ok=True)
        (state / "shutdown-request").unlink(missing_ok=True)
        log.write_text("")
        closed.write_text("")
        (tmp / "fixture-browser").write_text("")
        process = subprocess.Popen(["chroot", root, "/usr/sbin/elysium-qq-service", "resume"])
        try:
            launches = ("1", "0") if condition == "retry" else ("1",)
            profile = None
            for count, allow in enumerate(launches, 1):
                wait_for(lambda: len(log.read_text().splitlines()) == count, process)
                enabled, pid, identity = log.read_text().splitlines()[-1].split()
                assert allow == enabled
                if count == 1:
                    profile, previous = identity, pid
                else:
                    assert profile == identity and pid != previous and closed.read_text() == "1\n"
                    assert not Path(f"/proc/{previous}").exists(), "previous native process still running"
                with socket.socket(socket.AF_UNIX) as control:
                    control.bind(str(ipc))
                    wait_for(lambda: (state / "status").read_text().strip() == "running", process)
                    if condition != "retry":
                        (state / condition).touch()
                    (tmp / ("fixture-return-" + allow)).write_text("75\n")
            assert process.wait(timeout=5) == (1 if condition == "retry" else 0)
            assert len(log.read_text().splitlines()) == len(launches)
            assert closed.read_text().splitlines() == list(launches)
            assert len((tmp / "fixture-browser").read_text().splitlines()) == 1
            if condition == "retry":
                assert (state / "status").read_text().strip() == "runtimeFailed"
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)


if __name__ == "__main__":
    check_worker_exit(Path(sys.argv[2]))
    check_service(Path(sys.argv[1]))
    print("Worker exit 75, original profile, single restart, stop and shutdown suppression verified.")
