"""Tests for the `dm` command: in the itter program it hands over to the DMs
(with a marker the program catches), with plain ssh it says how to get the
program.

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
from itter.ssh.commands import misc, timeline  # noqa: E402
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

    def test_watch_is_drawn_again_after_a_chat(self):
        # A chat prints over the watch screen; what follows the marker is
        # shown when it is over. The new DMs (dm alone) stay on screen until
        # the next refresh, like what any other command prints in watch.
        async def redraw(shell, timeline_page_to_fetch):
            shell._chan.write("<watch, page %d>" % timeline_page_to_fetch)

        real, timeline.refresh_watch_display = timeline.refresh_watch_display, redraw
        try:
            for arg, want in (
                ("@bob", "\x1b]7777;itter-client;dm;@bob\x07<watch, page 2>"),
                ("", "\x1b]7777;itter-client;dm\x07"),
            ):
                shell = shell_for("SSH-2.0-itterclient_v0.1.0")
                shell._is_watching_timeline = True
                shell._current_timeline_page = 2
                asyncio.run(misc.handle_dm(shell, arg))
                self.assertEqual(shell._chan.text(), want, arg)
        finally:
            timeline.refresh_watch_display = real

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
            ("SSH-2.0-itterclient_v0.1.0", "Your new DMs, or write to a user."),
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


class SoulsMarkerTest(unittest.TestCase):
    """In watch, the program learns where the names in the sidebar are, to put
    the number of new DMs next to them. itter learns nothing about DMs."""

    def watching(self, client_version="SSH-2.0-itterclient_v0.1.0", width=100, height=30, names=("alice", "bob", "mira")):
        shell = shell_for(client_version)
        shell._sidebar_enabled = True
        shell._term_width, shell._term_height = width, height
        shell._sidebar_full_user_names = list(names)
        return shell

    def test_where_the_names_are(self):
        self.assertEqual(
            timeline._souls_markers(self.watching()),
            "\x1b]7777;itter-client;soul;4;alice\x07"
            "\x1b]7777;itter-client;soul;5;bob\x07"
            "\x1b]7777;itter-client;soul;6;mira\x07"
            "\x1b]7777;itter-client;souls;76;25;4;25\x07",
        )

    def test_only_the_names_on_screen(self):
        shell = self.watching(height=7, names=["soul%02d" % i for i in range(10)])
        shell._sidebar_scroll_offset = 3
        self.assertEqual(
            timeline._souls_markers(shell),
            "\x1b]7777;itter-client;soul;4;soul03\x07"
            "\x1b]7777;itter-client;soul;5;soul04\x07"
            "\x1b]7777;itter-client;souls;76;25;4;2\x07",
        )

    def test_nothing_for_plain_ssh_outside_watch_or_when_too_narrow(self):
        self.assertEqual(timeline._souls_markers(self.watching("SSH-2.0-OpenSSH_9.6")), "")
        self.assertEqual(timeline._souls_markers(self.watching(width=47)), "")
        self.assertNotEqual(timeline._souls_markers(self.watching(width=48)), "")
        shell = self.watching()
        shell._sidebar_enabled = False
        self.assertEqual(timeline._souls_markers(shell), "")

    def test_every_marker_is_short(self):
        # Older programs show a marker body longer than 128 bytes as text.
        shell = self.watching(names=["x" * 20] * 25)
        bodies = re.findall("\x1b]7777;itter-client;([^\x07]*)\x07", timeline._souls_markers(shell))
        self.assertEqual(len(bodies), 26)
        self.assertLessEqual(max(map(len, bodies)), 128)

    def test_after_every_redraw_behind_the_prompt(self):
        async def no_eets(*args, **kwargs):
            return []

        real = timeline.db.db_get_filtered_timeline_posts, timeline.db.db_get_user_following
        timeline.db.db_get_filtered_timeline_posts = no_eets
        timeline.db.db_get_user_following = no_eets
        try:
            shell = self.watching()
            shell._is_watching_timeline = True
            shell._active_sessions = {"bob": None, "alice": None}
            asyncio.run(timeline.refresh_watch_display(shell, timeline_page_to_fetch=1))
        finally:
            timeline.db.db_get_filtered_timeline_posts, timeline.db.db_get_user_following = real
        text = shell._chan.text()
        self.assertTrue(
            text.endswith(
                "(alice)itter> "
                "\x1b]7777;itter-client;soul;4;alice\x07"
                "\x1b]7777;itter-client;soul;5;bob\x07"
                "\x1b]7777;itter-client;souls;76;25;4;25\x07"
            ),
            repr(text[-200:]),
        )
