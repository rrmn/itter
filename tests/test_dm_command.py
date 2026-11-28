"""Tests for the `dm` command: in the itter program it opens the DMs (with a
marker the program catches), with plain ssh it says how to get the program.

    python -m unittest tests.test_dm_command -v        (from the repository root)
"""

import asyncio
import os
import re
import sys
import types
import unittest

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

import dotenv  # noqa: E402

dotenv.load_dotenv = lambda *args, **kwargs: False

import itter.core.config as config  # noqa: E402
from itter.ssh.commands import misc  # noqa: E402
from itter.ssh.dm_gate import DM_BANNER  # noqa: E402
from itter.ssh.shell import ItterShell, is_itter_program  # noqa: E402


class FakeChannel:
    def __init__(self):
        self.written = []

    def write(self, data):
        self.written.append(data)

    def text(self):
        return "".join(self.written)


def shell_for(client_version):
    shell = ItterShell(
        ssh_server_ref=None,
        initial_username="alice",
        authenticated_key=None,
        is_registration_flow=False,
        registration_details=None,
        client_version=client_version,
    )
    shell._chan = FakeChannel()
    return shell


def visible(text):
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


class DmCommandTest(unittest.TestCase):
    def test_recognises_the_program(self):
        self.assertTrue(is_itter_program("SSH-2.0-itterclient_v0.1.0"))
        self.assertTrue(is_itter_program("SSH-2.0-itterclient_dev"))
        self.assertFalse(is_itter_program("SSH-2.0-OpenSSH_9.6"))
        self.assertFalse(is_itter_program("SSH-2.0-itter-dm"))
        self.assertFalse(is_itter_program(None))
        self.assertFalse(is_itter_program(""))

    def test_program_gets_the_marker(self):
        for arg, marker in (
            ("", "dm"),
            ("@bob", "dm;@bob"),
            ("bob hello there", "dm;@bob"),
            ("@b!ob", "dm"),
            ("@" + "x" * 30, "dm"),
        ):
            shell = shell_for("SSH-2.0-itterclient_v0.1.0")
            asyncio.run(misc.handle_dm(shell, arg))
            self.assertEqual(shell._chan.text(), "\x1b]7777;itter-client;" + marker + "\x07", arg)

    def test_plain_ssh_is_told_where_to_get_it(self):
        shell = shell_for("SSH-2.0-OpenSSH_9.6")
        asyncio.run(misc.handle_dm(shell, "@bob"))
        text = visible(shell._chan.text())
        self.assertNotIn("\x1b]7777", text)
        self.assertIn(config.ITTER_CLIENT_INSTALL, text)
        self.assertIn("end-to-end encrypted", text)
        self.assertIn("not in here", text)
        self.assertIn("starts itter", text)

    def test_help_mentions_dm(self):
        for version, words in (
            ("SSH-2.0-itterclient_v0.1.0", "Open your DMs, or a chat with a user."),
            ("SSH-2.0-OpenSSH_9.6", "Open your DMs (needs the itter client)."),
        ):
            shell = shell_for(version)
            misc.show_help(shell)
            lines = visible(shell._chan.text()).split("\r\n")
            dm = [l for l in lines if l.lstrip().startswith("dm ")]
            self.assertEqual(len(dm), 1, lines)
            self.assertIn(words, dm[0])
            # in line with the other commands' descriptions
            settings = [l for l in lines if l.lstrip().startswith("settings ")][0]
            self.assertEqual(dm[0].index(" - "), settings.index(" - "), (dm[0], settings))

    def test_banner_says_where_to_get_it(self):
        self.assertIn(config.ITTER_CLIENT_INSTALL, DM_BANNER)


if __name__ == "__main__":
    unittest.main()
