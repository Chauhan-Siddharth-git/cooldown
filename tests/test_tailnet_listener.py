"""The dashboard's tailnet listener: a background job that never gives up.

On 2026-11-29 tailscale0 took longer to get an address than the startup wait, so the app
served loopback only and never tried again. The gate kept working, so nothing noticed.
No real sockets and no real time here: everything the loop touches is injected.
"""
import http.client
import json
import os
import socket
import threading
import time

import pytest

import app as budget

IP = "100.64.0.9"
URL = f"http://{IP}:5000"


@pytest.fixture(autouse=True)
def unbound(rdb, monkeypatch):
    monkeypatch.delenv("COOLDOWN_MONITOR_ORIGIN", raising=False)
    monkeypatch.delenv("COOLDOWN_LISTEN", raising=False)
    monkeypatch.setattr(budget, "MONITOR_PORT", 5000)
    monkeypatch.setattr(budget, "TAILNET_BOUND", None)


class Server:
    """Stands in for a waitress server. `during_run` runs while it is "serving"."""

    def __init__(self, during_run):
        self.during_run = during_run
        self.cleanup = []
        self.task_dispatcher = type("Dispatcher", (), {
            "shutdown": lambda _: self.cleanup.append("workers")})()

    def run(self):
        self.during_run()

    def close(self):
        self.cleanup.append("socket")


def test_it_is_still_trying_after_the_old_limit_and_publishes_once_bound(rdb, capsys):
    rdb.set("monitor_origin", "http://100.64.0.1:5000")     # left by the last process
    budget._publish_monitor_origin()                        # the startup write
    stop = threading.Event()
    addresses = [None] * 30 + [IP]                          # the old wait gave up at 20
    calls, while_polling, while_serving = [], [], []

    def iface(name):
        assert name == budget.TAILNET_IFACE
        while_polling.append(rdb.get("monitor_origin"))
        return addresses.pop(0)

    def serving():
        while_serving.append((budget.TAILNET_BOUND, rdb.get("monitor_origin"),
                              budget.monitor_origin()))
        stop.set()

    def make_server(**kw):
        calls.append(kw)
        return Server(serving)

    budget._tailnet_listener_loop(iface, make_server, lambda s: None, stop)

    assert calls == [{"listen": f"{IP}:5000"}]
    assert while_polling == [""] * 31
    assert while_serving == [(IP, URL, URL)]
    assert f"dashboard on {URL} (tailscale0, after 30s)" in capsys.readouterr().out


def test_it_polls_every_second_for_a_minute_then_every_ten():
    stop = threading.Event()
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 65:
            stop.set()

    budget._tailnet_listener_loop(lambda name: None, None, sleep, stop)

    assert sleeps == [1] * 60 + [10] * 5


def test_a_failed_bind_is_retried_and_nothing_is_published_until_one_succeeds(rdb):
    rdb.set("monitor_origin", "untouched")
    stop = threading.Event()
    attempts, sleeps = [], []
    errors_before = sum(n for k, n in budget._ERRORS.items() if k.endswith(":OSError"))

    def make_server(listen):
        attempts.append((budget.TAILNET_BOUND, rdb.get("monitor_origin")))
        if len(attempts) == 1:
            raise OSError(99, "Cannot assign requested address")
        return Server(stop.set)

    budget._tailnet_listener_loop(lambda name: IP, make_server, sleeps.append, stop)

    assert attempts == [(None, "untouched"), (None, "untouched")]
    assert sleeps[0] == 10
    errors_after = sum(n for k, n in budget._ERRORS.items() if k.endswith(":OSError"))
    assert errors_after == errors_before + 1


@pytest.mark.parametrize("ending", [None, OSError("select failed")],
                         ids=["returns", "raises"])
def test_when_run_ends_the_state_is_cleared_and_the_loop_starts_again(rdb, ending):
    stop = threading.Event()
    servers, between = [], []

    def first_run():
        assert budget.TAILNET_BOUND == IP and rdb.get("monitor_origin") == URL
        if ending:
            raise ending

    def make_server(listen):
        servers.append(Server(first_run if not servers else stop.set))
        return servers[-1]

    def sleep(seconds):
        between.append((budget.TAILNET_BOUND, rdb.get("monitor_origin"),
                        list(servers[0].cleanup)))

    budget._tailnet_listener_loop(lambda name: IP, make_server, sleep, stop)

    assert len(servers) == 2
    # Workers stop before the socket and trigger they use are closed.
    assert between[0] == (None, "", ["workers", "socket"])


def test_no_dashboard_links_while_nothing_is_bound(monkeypatch):
    """The "links lie" fault: the interface had its address, nobody was listening."""
    monkeypatch.setattr(budget, "_iface_ipv4", lambda name: IP)
    assert budget.monitor_origin() == ""
    monkeypatch.setattr(budget, "TAILNET_BOUND", IP)
    assert budget.monitor_origin() == URL
    monkeypatch.setenv("COOLDOWN_MONITOR_ORIGIN", "http://127.0.0.1:5000/")
    assert budget.monitor_origin() == "http://127.0.0.1:5000"


def test_the_thread_is_not_started_when_the_listen_address_is_overridden(monkeypatch):
    ran = []
    monkeypatch.setattr(budget, "_tailnet_listener_loop",
                        lambda *a: ran.append(threading.current_thread()))
    monkeypatch.setenv("COOLDOWN_LISTEN", "127.0.0.1:5000")
    assert budget._start_tailnet_listener(None) is None
    assert ran == []

    # The positive control: without the override it does start.
    monkeypatch.delenv("COOLDOWN_LISTEN")
    thread = budget._start_tailnet_listener(None)
    thread.join(5)
    assert ran == [thread]
    assert thread.name == "cooldown-tailnet" and thread.daemon


def test_retrying_a_failed_bind_leaks_nothing(rdb):
    """waitress starts its threads before it binds and never cleans up, so the bind has
    to happen first, on a socket that is closed again whenever it fails."""
    failures = 5
    stop = threading.Event()
    sockets, created = [], []

    class Sock:
        def __init__(self, family, kind):
            self.log = [("socket", family, kind)]
            self.fail = len(sockets) < failures
            sockets.append(self)

        def setsockopt(self, *args):
            self.log.append(("setsockopt",) + args)

        def bind(self, address):
            self.log.append(("bind", address))
            if self.fail:
                raise OSError(98, "Address already in use")

        def listen(self):
            self.log.append(("listen",))

        def close(self):
            self.log.append(("close",))

    def create_server(application, **kw):
        created.append((application, kw))
        return Server(stop.set)

    budget._tailnet_listener_loop(
        lambda name: IP,
        lambda listen: budget._tailnet_server(listen, create_server, Sock),
        lambda s: None, stop)

    assert len(sockets) == failures + 1
    opened = [("socket", socket.AF_INET, socket.SOCK_STREAM),
              ("setsockopt", socket.SOL_SOCKET, socket.SO_REUSEADDR, 1),
              ("bind", (IP, 5000))]
    for failed in sockets[:failures]:
        assert failed.log == opened + [("close",)]
    good = sockets[-1]
    assert good.log == opened + [("listen",)]
    assert created == [(budget.app, {"sockets": [good], "threads": 6})]

    # A failure after the bind closes the socket too.
    def broken(application, **kw):
        raise RuntimeError("can't start new thread")

    with pytest.raises(RuntimeError):
        budget._tailnet_server(f"{IP}:5000", broken, Sock)
    assert sockets[-1].log[-1] == ("close",)

    # Never every interface, and no socket is opened while deciding that.
    count = len(sockets)
    for listen in (":5000", "0.0.0.0:5000"):
        with pytest.raises(ValueError):
            budget._tailnet_server(listen, create_server, Sock)
    assert len(sockets) == count


def _pipes():
    """The pipes this process holds open, which is where a waitress trigger lives."""
    found = set()
    for fd in os.listdir("/proc/self/fd"):
        try:
            target = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:                         # the listing's own descriptor
            continue
        if target.startswith("pipe:"):
            found.add((fd, target))
    return found


def test_a_real_waitress_server_serves_and_is_torn_down_completely(rdb):
    """Every test above fakes create_server. This is the one that runs the call we make,
    and the teardown, against the library itself."""
    pytest.importorskip("waitress")
    from waitress.server import create_server

    pipes_before = _pipes()
    server = budget._tailnet_server("127.0.0.1:0", create_server)
    port = server.socket.getsockname()[1]
    assert _pipes() - pipes_before, "no trigger pipe seen -- the leak check checks nothing"

    def serve():
        try:
            server.run()
        except OSError:                         # select() on a just-closed descriptor
            pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/remaining?site=reddit", headers={"Connection": "close"})
        response = conn.getresponse()
        assert response.status == 200
        assert json.loads(response.read())["site"] == "reddit"
        conn.close()
        deadline = time.monotonic() + 5         # let the loop drop the client first
        while server.active_channels and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        budget._tailnet_close(server)
        thread.join(5)

    assert not thread.is_alive(), "the server loop is still running after teardown"
    assert _pipes() - pipes_before == set(), "the trigger pipe was left open"
    assert not server.task_dispatcher.threads, "worker threads were left running"
    # The port can be taken again, by the same path a rebind uses.
    budget._tailnet_close(budget._tailnet_server(f"127.0.0.1:{port}", create_server))
