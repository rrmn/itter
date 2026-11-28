"""Live timelines without Supabase Realtime: posting an eet tells the other
sessions that watch a timeline, straight from this server.

    python -m unittest tests.test_live_eets -v        (from the repository root)
"""

import asyncio
import os
import sys
import types
import unittest

for _name, _attrs in (
    ("supabase", {"AsyncClient": object, "Client": object, "create_client": None}),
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

import itter.data.database as db  # noqa: E402
import itter.services.realtime_manager as live  # noqa: E402
from itter.ssh.commands import eet  # noqa: E402


class Session:
    def __init__(self, username, watching):
        self.username = username
        self._is_watching_timeline = watching
        self._client_ip = "192.0.2.1"
        self.seen = []
        self.written = []

    async def handle_new_post_realtime(self, record):
        self.seen.append(record)

    def _write_to_channel(self, text):
        self.written.append(text)


class LiveEets(unittest.TestCase):
    def setUp(self):
        self.posted = []

        async def post(username, content, hashtags, mentions, ip):
            self.posted.append((username, content))

        self.saved_post = db.db_post_eet
        db.db_post_eet = post
        self.sessions = {
            "alice": Session("alice", watching=False),
            "bob": Session("bob", watching=True),
            "carol": Session("carol", watching=False),
        }
        live.init_realtime(self.sessions)

    def tearDown(self):
        db.db_post_eet = self.saved_post
        live.init_realtime({})

    def run_eet(self, author, text):
        async def go():
            await eet.handle_eet(self.sessions[author], text, [], [])
            await asyncio.sleep(0)  # let the notifications run

        asyncio.run(go())

    def test_watchers_hear_of_new_eets(self):
        self.run_eet("alice", "hello itter")
        self.assertEqual(self.posted, [("alice", "hello itter")])
        self.assertEqual([r["content"] for r in self.sessions["bob"].seen], ["hello itter"])
        self.assertEqual(self.sessions["carol"].seen, [])  # not watching
        self.assertIn("Eet posted!", self.sessions["alice"].written)

    def test_the_author_is_not_told_twice(self):
        self.sessions["alice"]._is_watching_timeline = True
        refreshed = []

        async def refresh(shell, timeline_page_to_fetch=1):
            refreshed.append(shell.username)

        from itter.ssh.commands import timeline

        saved = timeline.refresh_watch_display
        timeline.refresh_watch_display = refresh
        try:
            self.run_eet("alice", "mine")
        finally:
            timeline.refresh_watch_display = saved
        self.assertEqual(refreshed, ["alice"])  # its own refresh, once
        self.assertEqual(self.sessions["alice"].seen, [])
        self.assertEqual(len(self.sessions["bob"].seen), 1)

    def test_no_supabase_realtime(self):
        self.assertFalse(hasattr(live, "rt_client"))
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "..", "itter", "main.py")) as f:
            main = f.read()
        for gone in ("AsyncRealtimeClient", "start_realtime", "rt_client"):
            self.assertNotIn(gone, main)


if __name__ == "__main__":
    unittest.main()
