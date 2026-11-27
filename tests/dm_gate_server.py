"""Run itter's SSH server with nothing but the DM entrance, for trying the
DM client against it without a database.

    itter-relay -mem -users users.txt -proxy-protocol          # in itter-cli
    python -m tests.dm_gate_server --relay 127.0.0.1:8080      # here
    ITTER_HOST=127.0.0.1:8022 itter                            # the client

It is the real ItterSSHServer class. Account logins find no users (there is
no database behind it), so only user "dm" gets in, which is all the DM
client needs. With --user NAME --user-key FILE, that one account can log in
too, with the public key in FILE, to try the itter program's view of itter.
"""

import argparse
import asyncio
import os
import sys
import tempfile
import types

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
from itter.ssh.server import ItterSSHServer, init_ssh  # noqa: E402


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8022)
    ap.add_argument("--relay", default="127.0.0.1:8080", help="where itter-relay listens")
    ap.add_argument("--host-key", help="SSH host key file (default: a new one, kept for this run only)")
    ap.add_argument("--user", help="an account that can log in")
    ap.add_argument("--user-key", help="its public key (an authorized_keys line in a file)")
    args = ap.parse_args()

    config.DM_RELAY_ADDR = args.relay
    user_key = ""
    if args.user and args.user_key:
        with open(args.user_key) as f:
            # as itter stores keys: type and key, no comment
            user_key = " ".join(f.read().split()[:2])

    async def lookup(username):
        if args.user and username == args.user:
            return {"id": "1", "username": username}
        return None

    async def keys(user_id):
        return [{"public_key": user_key}] if user_key else []

    db.db_get_user_by_username = lookup
    db.db_get_user_public_keys = keys
    init_ssh({})

    key_path = args.host_key
    if not key_path:
        key_path = os.path.join(tempfile.mkdtemp(prefix="itter-dm-gate-"), "host_key")
        asyncssh.generate_private_key("ssh-ed25519").write_private_key(key_path)
    await asyncssh.create_server(
        ItterSSHServer, args.host, args.port, server_host_keys=[key_path], line_editor=False
    )
    print(f"DM entrance on ssh://{args.host}:{args.port} -> relay at {args.relay}", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
