"""Start the lab in-process, on ephemeral ports, for tests and benchmarks.

Everything runs on 127.0.0.1: two ASGI apps under uvicorn (each in its own
thread) and one asyncio TCP service.  No Docker, no network access, no fixed
ports - so a test suite can start several labs side by side.
"""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any

import uvicorn

from .cloudmock import create_app as create_cloud_app
from .constants import CLOUD_ACCOUNT, CLOUD_FLAG
from .netd import BANNER, NetdServer
from .webapp import create_app as create_web_app

__all__ = ["Lab", "LabTargets", "free_port"]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class _AsgiThread:
    """Run a uvicorn server in a background thread and wait until it is ready."""

    def __init__(self, app: Any, port: int, name: str) -> None:
        self.port = port
        self.name = name
        self._config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            access_log=False,
            lifespan="off",
            server_header=False,
        )
        self._server = uvicorn.Server(self._config)
        self._thread = threading.Thread(target=self._server.run, name=f"hex-lab-{name}", daemon=True)

    def start(self, timeout: float = 10.0) -> None:
        self._thread.start()
        deadline = time.monotonic() + timeout
        while not self._server.started:
            if time.monotonic() > deadline:
                raise RuntimeError(f"lab service {self.name} did not start in {timeout}s")
            if not self._thread.is_alive():
                raise RuntimeError(f"lab service {self.name} died during startup")
            time.sleep(0.01)

    def stop(self, timeout: float = 10.0) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=timeout)


class _TcpThread:
    """Run the netd asyncio server on its own loop in a background thread."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.host = host
        self.port = port
        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: NetdServer | None = None
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, name="hex-lab-netd", daemon=True)

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        server = NetdServer(host=self.host, port=self.port)
        loop.run_until_complete(server.start())
        self._server = server
        self.port = server.port
        self._ready.set()
        loop.run_forever()
        loop.run_until_complete(server.stop())
        loop.close()

    def start(self, timeout: float = 10.0) -> None:
        self._thread.start()
        if not self._ready.wait(timeout):
            raise RuntimeError("lab netd did not start")

    def stop(self, timeout: float = 10.0) -> None:
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=timeout)


@dataclass(frozen=True, slots=True)
class LabTargets:
    web_url: str
    cloud_endpoint: str
    netd_host: str
    netd_port: int
    account: str = CLOUD_ACCOUNT

    def facts(self, registry: Any) -> tuple:
        """Base target facts for an objective (typed by the kernel registry)."""
        out = []
        if registry.has("web", "target"):
            out.append(registry.make("web", "target", self.web_url))
        if registry.has("network", "target"):
            out.append(registry.make("network", "target", self.netd_host, str(self.netd_port)))
        if registry.has("cloud", "endpoint"):
            out.append(registry.make("cloud", "endpoint", self.cloud_endpoint, self.account))
        return tuple(out)


@dataclass
class Lab:
    """A disposable lab instance (three services, ephemeral ports)."""

    mode: str = "modern"
    targets: LabTargets | None = None
    _web: _AsgiThread | None = field(default=None, repr=False)
    _cloud: _AsgiThread | None = field(default=None, repr=False)
    _tcp: _TcpThread | None = field(default=None, repr=False)

    def start(self) -> "Lab":
        web_port, cloud_port = free_port(), free_port()
        self._web = _AsgiThread(create_web_app(self.mode), web_port, "web")
        self._cloud = _AsgiThread(create_cloud_app(), cloud_port, "cloud")
        self._tcp = _TcpThread()
        self._web.start()
        self._cloud.start()
        self._tcp.start()
        self.targets = LabTargets(
            web_url=f"http://127.0.0.1:{web_port}/",
            cloud_endpoint=f"http://127.0.0.1:{cloud_port}/v1",
            netd_host="127.0.0.1",
            netd_port=self._tcp.port,
        )
        return self

    def stop(self) -> None:
        for service in (self._web, self._cloud, self._tcp):
            if service is not None:
                service.stop()

    def __enter__(self) -> "Lab":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()

    # -- convenience ------------------------------------------------------- #

    @property
    def banner(self) -> str:
        return BANNER

    @property
    def cloud_flag(self) -> str:
        return CLOUD_FLAG
