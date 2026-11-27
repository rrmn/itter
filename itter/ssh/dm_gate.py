# /itter/ssh/dm_gate.py
"""The entrance for the itter DM client (itter-cli).

End-to-end encrypted DMs are handled by a separate program, the DM relay. It
runs next to this app and listens on this machine only. The DM client reaches
it through this SSH port, so nobody needs a second address:

  * The client connects as the SSH user "dm". That user needs no login: the
    relay authenticates every single request itself, with keys that never
    leave the user's device. A "dm" connection gets no shell.
  * It may open channels to exactly one destination, DM_HOST:DM_PORT (a name,
    not a real address). Each channel is piped to the relay.
  * Every piped connection starts with a PROXY protocol line, so the relay
    knows the client's real address and its rate limits count real clients.
  * Because nobody logs in here, the entrance looks after itself: a limited
    number of connections in total and per address, a limited number of
    channels per connection, and a connection that has no channel open for a
    while is closed (the client simply comes back when it has something to do).

Nothing readable passes through here. The relay stores and forwards
ciphertext only, and this module only moves bytes.

The entrance is closed unless DM_RELAY_ADDR is set (see config.py).

The limits per address, here and in the relay, assume that this app sees
where its clients really come from. Behind a proxy that hides that, all
clients share them: raise DM_MAX_PER_ADDRESS then.
"""

import asyncio
import ipaddress
from typing import Any, Dict, Optional, Tuple

import asyncssh

import itter.core.config as config
import itter.core.utils as utils

DM_USER = "dm"  # cannot collide with an account: usernames have 3-20 characters
DM_HOST = "itter-dm"
DM_PORT = 1

DM_BANNER = (
    "Ehm... this entrance is for the itter client, not for humans. Get it:\r\n"
    "  " + config.ITTER_CLIENT_INSTALL + "\r\n"
    "(For itter itself, log in with your own username.)\r\n"
)

CONNECT_TIMEOUT = 5.0  # seconds to reach the relay
MAX_CHANNELS = 8  # open at the same time, per SSH connection
MAX_CONNECTIONS = 2000  # DM clients connected at the same time...
# ...and from one address (several people can share one):
MAX_PER_ADDRESS = int(getattr(config, "DM_MAX_PER_ADDRESS", 32))
IDLE_SECONDS = 120.0  # without an open channel for this long, a connection is closed
HIGH_WATER = 256 * 1024  # bytes waiting for the relay before the client is slowed down

# The DM connections that are open right now: server object -> client address.
_connections: Dict[Any, str] = {}


def relay_address() -> Optional[Tuple[str, int]]:
    """Where the DM relay listens, or None if the entrance is closed."""
    addr = str(getattr(config, "DM_RELAY_ADDR", "") or "").strip()
    if not addr:
        return None
    host, sep, port = addr.rpartition(":")
    try:
        if not sep or not host:
            raise ValueError(addr)
        return host.strip("[]"), int(port)
    except ValueError:
        utils.debug_log(f"DM_RELAY_ADDR is not host:port: {addr!r}")
        return None


def enabled() -> bool:
    return relay_address() is not None


def is_dm_user(username: str) -> bool:
    return username == DM_USER


def is_relay(dest_host: str, dest_port: int) -> bool:
    return dest_host == DM_HOST and dest_port == DM_PORT


def _address(conn: Any) -> str:
    try:
        return str(conn.get_extra_info("peername")[0])
    except (TypeError, IndexError, AttributeError):
        return "?"


def admit(owner: Any, conn: Any) -> bool:
    """Count a DM connection in. False if there are too many already."""
    if owner in _connections:
        return True
    addr = _address(conn)
    if len(_connections) >= MAX_CONNECTIONS:
        utils.debug_log("dm gate: too many DM connections, one refused")
        return False
    if sum(1 for a in _connections.values() if a == addr) >= MAX_PER_ADDRESS:
        utils.debug_log(f"dm gate: too many DM connections from {addr}, one refused")
        return False
    _connections[owner] = addr
    _touch(owner)
    _arm_idle_check(owner, conn)
    return True


def release(owner: Any) -> None:
    """A DM connection is gone."""
    _connections.pop(owner, None)
    handle = getattr(owner, "dm_idle_check", None)
    if handle is not None:
        handle.cancel()
        owner.dm_idle_check = None


def _touch(owner: Any) -> None:
    owner.dm_last_active = asyncio.get_running_loop().time()


def _arm_idle_check(owner: Any, conn: Any) -> None:
    owner.dm_idle_check = asyncio.get_running_loop().call_later(
        IDLE_SECONDS, _idle_check, owner, conn
    )


def _idle_check(owner: Any, conn: Any) -> None:
    if owner not in _connections:
        return
    idle_for = asyncio.get_running_loop().time() - getattr(owner, "dm_last_active", 0.0)
    if getattr(owner, "dm_channels", 0) == 0 and idle_for >= IDLE_SECONDS:
        utils.debug_log(f"dm gate: closing an idle DM connection from {_address(conn)}")
        conn.close()
        return
    _arm_idle_check(owner, conn)


def proxy_line(client: Any, relay: Any) -> bytes:
    """PROXY protocol (version 1) line naming the client's address."""
    try:
        src = ipaddress.ip_address(client[0])
        if src.version == 6 and src.ipv4_mapped:
            src = src.ipv4_mapped
        try:
            dst = ipaddress.ip_address(relay[0])
            dst_port = int(relay[1])
        except (TypeError, ValueError, IndexError):
            dst, dst_port = None, 0
        if dst is None or dst.version != src.version:
            dst = ipaddress.ip_address("127.0.0.1" if src.version == 4 else "::1")
        family = "TCP4" if src.version == 4 else "TCP6"
        return f"PROXY {family} {src} {dst} {int(client[1])} {dst_port}\r\n".encode(
            "ascii"
        )
    except (TypeError, ValueError, IndexError):
        return b"PROXY UNKNOWN\r\n"


class _Pipe(asyncssh.SSHTCPSession):
    """One channel of a DM client, piped to the relay."""

    def __init__(
        self,
        owner: Any,
        relay_reader: asyncio.StreamReader,
        relay_writer: asyncio.StreamWriter,
    ) -> None:
        self._owner = owner
        self._reader = relay_reader
        self._writer = relay_writer
        self._chan: Optional[asyncssh.SSHTCPChannel] = None
        self._task: Optional["asyncio.Task[None]"] = None
        self._client_ready = asyncio.Event()
        self._client_ready.set()
        self._draining = False
        self._closed = False

    # --- relay -> client ---

    def connection_made(self, chan: asyncssh.SSHTCPChannel) -> None:
        self._chan = chan
        self._task = asyncio.ensure_future(self._to_client())

    async def _to_client(self) -> None:
        chan = self._chan
        assert chan is not None
        try:
            while True:
                data = await self._reader.read(65536)
                if not data:
                    break
                await self._client_ready.wait()
                chan.write(data)
            chan.write_eof()
        except asyncio.CancelledError:
            raise
        except (OSError, asyncssh.Error) as e:
            utils.debug_log(f"dm pipe: relay to client ended: {e}")
        finally:
            if not self._closed:
                chan.close()

    def pause_writing(self) -> None:
        self._client_ready.clear()

    def resume_writing(self) -> None:
        self._client_ready.set()

    # --- client -> relay ---

    def data_received(self, data: bytes, datatype: asyncssh.DataType) -> None:
        try:
            self._writer.write(data)
            transport = self._writer.transport
            if (
                not self._draining
                and self._chan is not None
                and transport.get_write_buffer_size() > HIGH_WATER
            ):
                self._draining = True
                self._chan.pause_reading()
                asyncio.ensure_future(self._drain())
        except (OSError, RuntimeError) as e:
            utils.debug_log(f"dm pipe: client to relay ended: {e}")
            if self._chan is not None:
                self._chan.close()

    async def _drain(self) -> None:
        try:
            await self._writer.drain()
        except (OSError, RuntimeError):
            pass
        finally:
            self._draining = False
            if self._chan is not None and not self._closed:
                self._chan.resume_reading()

    def eof_received(self) -> bool:
        try:
            if self._writer.can_write_eof():
                self._writer.write_eof()
        except (OSError, RuntimeError):
            pass
        return True  # keep the channel open for what the relay still sends

    def connection_lost(self, exc: Optional[Exception]) -> None:
        self._closed = True
        self._client_ready.set()
        if self._task is not None:
            self._task.cancel()
        try:
            self._writer.close()
        except (OSError, RuntimeError):
            pass
        self._owner.dm_channels = max(0, getattr(self._owner, "dm_channels", 1) - 1)
        _touch(self._owner)


async def open_pipe(owner: Any, conn: asyncssh.SSHServerConnection) -> _Pipe:
    """Connect one channel of a DM client to the relay.

    Raises ChannelOpenError, which refuses the channel, if that is not possible.
    """
    addr = relay_address()
    if addr is None:
        raise asyncssh.ChannelOpenError(
            asyncssh.OPEN_ADMINISTRATIVELY_PROHIBITED, "DMs are not offered here"
        )
    if getattr(owner, "dm_channels", 0) >= MAX_CHANNELS:
        raise asyncssh.ChannelOpenError(
            asyncssh.OPEN_RESOURCE_SHORTAGE, "too many channels on this connection"
        )
    owner.dm_channels = getattr(owner, "dm_channels", 0) + 1
    _touch(owner)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(addr[0], addr[1]), CONNECT_TIMEOUT
        )
    except (OSError, asyncio.TimeoutError) as e:
        owner.dm_channels = max(0, owner.dm_channels - 1)
        utils.debug_log(f"dm pipe: relay at {addr[0]}:{addr[1]} unreachable: {e}")
        raise asyncssh.ChannelOpenError(
            asyncssh.OPEN_CONNECT_FAILED, "DM relay unavailable"
        ) from None
    writer.write(
        proxy_line(conn.get_extra_info("peername"), writer.get_extra_info("peername"))
    )
    return _Pipe(owner, reader, writer)
