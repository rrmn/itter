# /realtime_manager.py
# Live timelines. Every eet is posted through this server, so the server tells
# the sessions that watch a timeline itself, right after it stores the eet. No
# Supabase Realtime: its change feed polled the database about once a second,
# all day, and ate the project's Disk IO budget.
import asyncio
from typing import Dict, Any, Optional, TYPE_CHECKING

from itter.core.utils import debug_log
if TYPE_CHECKING:
    from itter.ssh.shell import ItterShell

active_sessions_ref: Optional[Dict[str, "ItterShell"]] = None


def init_realtime(sessions_dict: Dict[str, "ItterShell"]):
    """Gives the module the server's sessions."""
    global active_sessions_ref
    active_sessions_ref = sessions_dict
    debug_log("Realtime manager module initialized.")


def new_post(post_record: Dict[str, Any], author: Optional[str] = None):
    """Tells every session that watches a timeline about a new eet. The
    author's own session refreshes itself already, so it is skipped."""
    if not active_sessions_ref:
        return
    for username, session in list(active_sessions_ref.items()):
        if author and username == author:
            continue
        handler = getattr(session, "handle_new_post_realtime", None)
        if getattr(session, "_is_watching_timeline", False) and callable(handler):
            asyncio.create_task(handler(post_record))
