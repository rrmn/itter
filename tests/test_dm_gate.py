"""Tests for the DM entrance (itter/ssh/dm_gate.py), run against the real
SSH server class with a stand-in for the relay.

    python -m unittest tests.test_dm_gate -v        (from the repository root)

They need the app's own requirements and nothing else. No database is
touched: the two lookups a login makes are replaced by fixed answers.
"""

import asyncio
import os
import sys
import types
import unittest

# The server module imports the database layer, which imports the Supabase
# client. Nothing here talks to a database, so a missing client is stubbed.
for _name, _attrs in (
    ("supabase", {"AsyncClient": object, "Client": object}),
    ("postgrest", {}),
    ("postgrest.types", {"CountMethod": object}),
):
    try:
        __import__(_name)
    except ImportError:
        _mod = types.ModuleType(_name)
        for _k, _v in _attrs.items():
            setattr(_mod, _k, _v)
        sys.modules[_name] = _mod

os.environ.setdefault("IP_HASH_SALT", "tests")

# Nothing here needs the secrets in .env, so the app's configuration module is
# kept from reading that file.
import dotenv  # noqa: E402

dotenv.load_dotenv = lambda *args, **kwargs: False

import asyncssh  # noqa: E402

import itter.core.config as config  # noqa: E402
import itter.data.database as db  # noqa: E402
from itter.ssh import dm_gate  # noqa: E402
from itter.ssh.server import ItterSSHServer, init_ssh  # noqa: E402


# The post-quantum hybrid key exchange (X25519 with ML-KEM-768).
PQ_KEX = "mlkem768x25519-sha256"


class FakeRelay:
    """Listens like the DM relay: a PROXY line first, then it echoes."""

    def __init__(self) -> None:
        self.proxy_lines = []
        self.server = None
        self.port = 0

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def _serve(self, reader, writer) -> None:
        try:
            self.proxy_lines.append(await reader.readline())
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None


class DMGateTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.relay = FakeRelay()
        await self.relay.start()
        config.DM_RELAY_ADDR = f"127.0.0.1:{self.relay.port}"

        self.alice_key = asyncssh.generate_private_key("ssh-ed25519")
        alice_pub = self.alice_key.export_public_key().decode().strip()

        async def user(username):
            return {"id": "u-alice", "username": "alice"} if username == "alice" else None

        async def keys(user_id):
            return [{"name": "laptop", "public_key": alice_pub}]

        async def touched(user_id, name):
            return None

        self._saved = (
            db.db_get_user_by_username,
            db.db_get_user_public_keys,
            db.db_update_key_last_used,
        )
        db.db_get_user_by_username = user
        db.db_get_user_public_keys = keys
        db.db_update_key_last_used = touched

        init_ssh({})
        self.server = await asyncssh.create_server(
            ItterSSHServer,
            "127.0.0.1",
            0,
            server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")],
            line_editor=False,
        )
        self.port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self) -> None:
        self.server.close()
        await self.server.wait_closed()
        await self.relay.stop()
        (
            db.db_get_user_by_username,
            db.db_get_user_public_keys,
            db.db_update_key_last_used,
        ) = self._saved
        config.DM_RELAY_ADDR = ""

    def connect(self, username="dm", **kw):
        kw.setdefault("client_keys", None)
        return asyncssh.connect(
            "127.0.0.1", self.port, username=username, known_hosts=None, **kw
        )

    async def test_dm_client_reaches_the_relay_without_a_login(self) -> None:
        async with self.connect() as conn:
            reader, writer = await conn.open_connection(dm_gate.DM_HOST, dm_gate.DM_PORT)
            request = b"GET /v1/keys/alice HTTP/1.1\r\n\r\n"
            writer.write(request)
            self.assertEqual(await reader.readexactly(len(request)), request)
            writer.close()
        line = self.relay.proxy_lines[0]
        self.assertRegex(line, rb"^PROXY TCP4 127\.0\.0\.1 127\.0\.0\.1 \d+ \d+\r\n$")
        self.assertEqual(int(line.split()[5]), self.relay.port)

    async def test_the_server_offers_the_post_quantum_key_exchange(self) -> None:
        # A client that takes nothing but the ML-KEM hybrid gets connected.
        # Recent OpenSSH clients ask for it and warn when a server does not
        # have it. asyncssh has it from 2.24 on with the cryptography package
        # alone, which is why requirements.txt asks for that; older versions
        # only have it when the liboqs library is installed.
        try:
            conn = await self.connect(kex_algs=[PQ_KEX])
        except ValueError as exc:
            self.fail(
                f"this asyncssh ({asyncssh.__version__}) cannot do {PQ_KEX}: {exc}. "
                'Upgrade with: pip install -U "asyncssh>=2.24.1,<3.0.0"'
            )
        async with conn:
            reader, writer = await conn.open_connection(dm_gate.DM_HOST, dm_gate.DM_PORT)
            writer.write(b"ping")
            self.assertEqual(await reader.readexactly(4), b"ping")
            writer.close()
        # Accounts get it as well: the key exchange comes before the login.
        async with self.connect("alice", client_keys=[self.alice_key], kex_algs=[PQ_KEX]):
            pass

    async def test_the_entrance_has_no_shell(self) -> None:
        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.create_session(asyncssh.SSHClientSession)
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.run("id")

    async def test_it_leads_to_the_relay_only(self) -> None:
        async with self.connect() as conn:
            for host, port in (
                ("127.0.0.1", self.relay.port),  # even the relay's real address
                ("localhost", 22),
                (dm_gate.DM_HOST, 2),
                ("example.com", 80),
            ):
                with self.assertRaises(asyncssh.ChannelOpenError, msg=f"{host}:{port}"):
                    await conn.open_connection(host, port)
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.open_unix_connection("/var/run/docker.sock")
            with self.assertRaises(asyncssh.ChannelListenError):
                await conn.forward_remote_port("127.0.0.1", 0, "127.0.0.1", 1)
        self.assertEqual(self.relay.proxy_lines, [])

    async def test_closed_entrance_is_a_user_that_does_not_exist(self) -> None:
        config.DM_RELAY_ADDR = ""
        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect():
                pass
        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect(client_keys=[self.alice_key]):
                pass

    async def test_accounts_get_no_such_channel(self) -> None:
        # A normal login is unchanged, and it cannot open connections at all.
        async with self.connect("alice", client_keys=[self.alice_key]) as conn:
            for host, port in ((dm_gate.DM_HOST, dm_gate.DM_PORT), ("127.0.0.1", self.relay.port)):
                with self.assertRaises(asyncssh.ChannelOpenError):
                    await conn.open_connection(host, port)
        # ...and a wrong key is still a wrong key.
        with self.assertRaises(asyncssh.PermissionDenied):
            async with self.connect("alice", client_keys=[asyncssh.generate_private_key("ssh-ed25519")]):
                pass
        self.assertEqual(self.relay.proxy_lines, [])

    async def test_an_account_still_gets_its_shell(self) -> None:
        # What the app is for, with whatever asyncssh is installed: log in
        # with a key, get the shell, run a command, leave.
        async with self.connect("alice", client_keys=[self.alice_key]) as conn:
            proc = await conn.create_process(term_type="xterm-256color", term_size=(100, 30))
            await asyncio.wait_for(proc.stdout.readuntil("itter.sh Commands:"), 10)
            proc.stdin.write("help\r")
            await asyncio.wait_for(proc.stdout.readuntil("itter.sh Commands:"), 10)
            proc.stdin.write("exit\r")
            await asyncio.wait_for(proc.wait_closed(), 10)
        self.assertEqual(self.relay.proxy_lines, [])

    async def test_relay_down_refuses_the_channel(self) -> None:
        await self.relay.stop()
        async with self.connect() as conn:
            with self.assertRaises(asyncssh.ChannelOpenError) as cm:
                await conn.open_connection(dm_gate.DM_HOST, dm_gate.DM_PORT)
            self.assertEqual(cm.exception.code, asyncssh.OPEN_CONNECT_FAILED)
            # Back up: the same connection works again.
            await self.relay.start()
            config.DM_RELAY_ADDR = f"127.0.0.1:{self.relay.port}"
            reader, writer = await conn.open_connection(dm_gate.DM_HOST, dm_gate.DM_PORT)
            writer.write(b"ping")
            self.assertEqual(await reader.readexactly(4), b"ping")

    async def test_large_transfers_both_ways(self) -> None:
        blob = os.urandom(3 * 1024 * 1024)
        async with self.connect() as conn:
            reader, writer = await conn.open_connection(dm_gate.DM_HOST, dm_gate.DM_PORT)

            async def send() -> None:
                for i in range(0, len(blob), 100_000):
                    writer.write(blob[i : i + 100_000])
                    await writer.drain()
                writer.write_eof()

            sender = asyncio.ensure_future(send())
            got = await asyncio.wait_for(reader.read(), 60)
            await sender
        self.assertEqual(len(got), len(blob))
        self.assertEqual(got, blob)

    async def test_channels_per_connection_are_limited(self) -> None:
        async with self.connect() as conn:
            open_ = [
                await conn.open_connection(dm_gate.DM_HOST, dm_gate.DM_PORT)
                for _ in range(dm_gate.MAX_CHANNELS)
            ]
            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.open_connection(dm_gate.DM_HOST, dm_gate.DM_PORT)
            reader, writer = open_.pop()
            writer.close()
            await writer.wait_closed()
            for _ in range(50):  # the slot is freed when the close has been processed
                try:
                    r, w = await conn.open_connection(dm_gate.DM_HOST, dm_gate.DM_PORT)
                    break
                except asyncssh.ChannelOpenError:
                    await asyncio.sleep(0.05)
            else:
                self.fail("closing a channel did not free its slot")
            w.write(b"ok")
            self.assertEqual(await r.readexactly(2), b"ok")

    async def test_connections_are_limited_per_address(self) -> None:
        saved = dm_gate.MAX_PER_ADDRESS
        dm_gate.MAX_PER_ADDRESS = 2
        try:
            first = await self.connect()
            second = await self.connect()
            with self.assertRaises(asyncssh.PermissionDenied):
                await self.connect()
            first.close()
            await first.wait_closed()
            for _ in range(50):  # the place is free once the server has seen the close
                try:
                    third = await self.connect()
                    break
                except asyncssh.PermissionDenied:
                    await asyncio.sleep(0.05)
            else:
                self.fail("closing a connection did not make room for another")
            reader, writer = await third.open_connection(dm_gate.DM_HOST, dm_gate.DM_PORT)
            writer.write(b"ok")
            self.assertEqual(await reader.readexactly(2), b"ok")
            for conn in (second, third):
                conn.close()
                await conn.wait_closed()
        finally:
            dm_gate.MAX_PER_ADDRESS = saved
        for _ in range(50):
            if not dm_gate._connections:
                break
            await asyncio.sleep(0.05)
        self.assertEqual(dm_gate._connections, {})

    async def test_idle_connections_are_closed_busy_ones_are_not(self) -> None:
        saved = dm_gate.IDLE_SECONDS
        dm_gate.IDLE_SECONDS = 0.3
        try:
            idle = await self.connect()
            busy = await self.connect()
            reader, writer = await busy.open_connection(dm_gate.DM_HOST, dm_gate.DM_PORT)
            await asyncio.wait_for(idle.wait_closed(), 5)  # the server hangs up on it
            await asyncio.sleep(0.5)
            writer.write(b"still here")  # a channel is open: this one stays
            self.assertEqual(await reader.readexactly(10), b"still here")
            writer.close()
            await asyncio.wait_for(busy.wait_closed(), 5)  # and goes once it is idle too
        finally:
            dm_gate.IDLE_SECONDS = saved

    async def test_relay_closing_ends_the_channel(self) -> None:
        async with self.connect() as conn:
            reader, writer = await conn.open_connection(dm_gate.DM_HOST, dm_gate.DM_PORT)
            writer.write(b"x")
            self.assertEqual(await reader.readexactly(1), b"x")
            writer.write_eof()  # the relay stand-in answers end of input by closing
            self.assertEqual(await asyncio.wait_for(reader.read(), 10), b"")


class ProxyLineTest(unittest.TestCase):
    def test_lines(self) -> None:
        for client, relay, want in (
            (("203.0.113.7", 50000), ("127.0.0.1", 8080), b"PROXY TCP4 203.0.113.7 127.0.0.1 50000 8080\r\n"),
            (("2001:db8::1", 50000, 0, 0), ("127.0.0.1", 8080), b"PROXY TCP6 2001:db8::1 ::1 50000 8080\r\n"),
            (("::ffff:203.0.113.7", 50000, 0, 0), ("127.0.0.1", 8080), b"PROXY TCP4 203.0.113.7 127.0.0.1 50000 8080\r\n"),
            (("203.0.113.7", 50000), ("::1", 8080, 0, 0), b"PROXY TCP4 203.0.113.7 127.0.0.1 50000 8080\r\n"),
            (("203.0.113.7", 50000), None, b"PROXY TCP4 203.0.113.7 127.0.0.1 50000 0\r\n"),
            (None, ("127.0.0.1", 8080), b"PROXY UNKNOWN\r\n"),
            (("not an address", 1), ("127.0.0.1", 8080), b"PROXY UNKNOWN\r\n"),
        ):
            self.assertEqual(dm_gate.proxy_line(client, relay), want)

    def test_relay_address(self) -> None:
        saved = config.DM_RELAY_ADDR
        try:
            for value, want in (
                ("", None),
                ("127.0.0.1:8080", ("127.0.0.1", 8080)),
                ("[::1]:8080", ("::1", 8080)),
                ("localhost", None),
                ("127.0.0.1:http", None),
            ):
                config.DM_RELAY_ADDR = value
                self.assertEqual(dm_gate.relay_address(), want, value)
                self.assertEqual(dm_gate.enabled(), want is not None)
        finally:
            config.DM_RELAY_ADDR = saved


if __name__ == "__main__":
    unittest.main()
