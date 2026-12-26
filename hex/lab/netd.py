"""Disposable line-protocol TCP service ("netd") for the HEX lab.

Protocol (one connection, plain text, every response ends with ``END``)::

    C: HELLO
    S: HEXNETD/1 ready
    S: END
    C: AUTH <token>
    S: OK ops                (or: ERR bad-token)
    S: END
    C: CONFIG
    S: {"access_key_id": "...", ...}
    S: END

The explicit ``END`` terminator makes the exchange self-delimiting: a client
(and a replaying verifier) never has to guess how much was written or wait for
a timeout, so the captured bytes are the same every single time.

The operator node is reachable only with the token that the web application
leaks, which makes it the pivot between the web and network domains.  The config
blob it returns is the credential that opens the cloud mock.
"""

from __future__ import annotations

import asyncio

from .constants import OPS_TOKEN, netd_auth_ok, netd_config

__all__ = ["serve", "NetdServer", "BANNER"]

BANNER = "HEXNETD/1 ready"


async def _handle(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    token: str,
    delay: float = 0.0,
) -> None:
    authenticated = False
    try:
        while True:
            line = await reader.readline()
            if not line:
                break
            command = line.decode("utf-8", errors="replace").strip()
            if delay:
                await asyncio.sleep(delay)
            if command == "HELLO":
                writer.write(f"{BANNER}\nEND\n".encode())
            elif command == f"AUTH {token}":
                authenticated = True
                writer.write(f"{netd_auth_ok()}\nEND\n".encode())
            elif command.startswith("AUTH "):
                writer.write(b"ERR bad-token\nEND\n")
            elif command == "CONFIG":
                if not authenticated:
                    writer.write(b"ERR auth-required\nEND\n")
                else:
                    writer.write(f"{netd_config()}\nEND\n".encode())
            elif command in {"QUIT", ""}:
                break
            else:
                writer.write(b"ERR unknown-command\nEND\n")
            await writer.drain()
    finally:
        try:
            await writer.drain()
        except (ConnectionError, RuntimeError):  # pragma: no cover - peer vanished
            pass
        writer.close()


class NetdServer:
    """A tiny asyncio server with a thread-friendly lifecycle."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0, token: str = OPS_TOKEN) -> None:
        self.host = host
        self.port = port
        self.token = token
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> "NetdServer":
        async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await _handle(reader, writer, token=self.token)

        self._server = await asyncio.start_server(handler, self.host, self.port)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def serve_forever(self) -> None:
        await self.start()
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()


async def serve(host: str = "0.0.0.0", port: int = 2222, token: str = OPS_TOKEN) -> None:
    await NetdServer(host=host, port=port, token=token).serve_forever()
