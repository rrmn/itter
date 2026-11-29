# /itter/ssh/commands/misc.py
import re
from typing import TYPE_CHECKING

import itter.core.config as config
from itter.core.utils import BOLD, RESET, FG_BRIGHT_BLACK

if TYPE_CHECKING:
    from itter.ssh.shell import ItterShell


def display_welcome_banner(shell: "ItterShell"):
    shell._clear_screen()
    banner_lines = shell._banner_text.splitlines()
    for line in banner_lines:
        shell._write_to_channel(line)
    shell._write_to_channel()


def show_help(shell: "ItterShell"):
    dm_help = (
        "Your new DMs, or write to a user."
        if getattr(shell, "via_program", False)
        else "Open your DMs (needs the itter client)."
    )
    help_text = (
        f"\r\nitter.sh Commands:\r\n"
        f"  {BOLD}e{RESET}et {FG_BRIGHT_BLACK}<text>{RESET}                     - Post an eet (max {config.EET_MAX_LENGTH} chars).\r\n"
        f"  {BOLD}w{RESET}atch {FG_BRIGHT_BLACK}[mine|all|#chan|@user]{RESET}   - Live timeline view (Default: all).\r\n"
        f"  {BOLD}t{RESET}ime{BOLD}l{RESET}ine {FG_BRIGHT_BLACK}[mine|all|#chan|@user] [<page>]{RESET} - Show eets (Default: all, 1).\r\n"
        f"  {BOLD}f{RESET}ollow {FG_BRIGHT_BLACK}[#chan|@user] --list{RESET}    - Follow a user or channel, list follows.\r\n"
        f"  {BOLD}u{RESET}n{BOLD}f{RESET}ollow {FG_BRIGHT_BLACK}[#chan|@user]{RESET}         - Unfollow a user or channel.\r\n"
        f"  {BOLD}i{RESET}gnore {FG_BRIGHT_BLACK}@<user> --list{RESET}          - Ignore a user, list ignored users.\r\n"
        f"  {BOLD}u{RESET}n{BOLD}i{RESET}gnore {FG_BRIGHT_BLACK}@<user>{RESET}               - Unignore a user.\r\n"
        f"  {BOLD}p{RESET}rofile {FG_BRIGHT_BLACK}[@<user>]{RESET}              - View a user profile (yours if no user specified).\r\n"
        f"  {BOLD}p{RESET}rofile {BOLD}e{RESET}dit {FG_BRIGHT_BLACK}<options>{RESET}         - Edit your profile (e.g., -name, -email, --reset).\r\n"
        f"  {BOLD}s{RESET}ettings {FG_BRIGHT_BLACK}[pagesize|key]{RESET}        - View/change settings (e.g., public keys).\r\n"
        f"  {BOLD}d{RESET}m {FG_BRIGHT_BLACK}[@<user>]{RESET}                   - {dm_help}\r\n"
        f"  {BOLD}h{RESET}elp                           - Show this excellent help message again.\r\n"
        f"  {BOLD}c{RESET}lear                          - Clear the screen.\r\n"
        f"  e{BOLD}x{RESET}it                           - Exit watch mode or disconnect from itter.sh.\r\n"
    )
    shell._write_to_channel(help_text)


async def handle_exit_command(shell: "ItterShell"):
    if shell._is_watching_timeline:
        shell._is_watching_timeline = False
        shell._sidebar_enabled = False  # Disable sidebar
        if (
            shell._timeline_auto_refresh_task
            and not shell._timeline_auto_refresh_task.done()
        ):
            shell._timeline_auto_refresh_task.cancel()
        # Restore normal screen after exiting watch mode
        shell._clear_screen()
        display_welcome_banner(shell)
        show_help(shell)
        shell._prompt()
    else:
        shell._write_to_channel("\nLater!")
        shell.close()


async def handle_help(shell: "ItterShell"):
    display_welcome_banner(shell)
    show_help(shell)


async def handle_clear(shell: "ItterShell"):
    shell._clear_screen()
    if shell._is_watching_timeline:
        # We need to import timeline inside the function to avoid circular dependency
        from . import timeline as timeline_cmd

        await timeline_cmd.refresh_watch_display(
            shell, timeline_page_to_fetch=shell._current_timeline_page
        )
    else:
        shell._prompt()


# The itter program finds this in what itter sends, and has the terminal for
# the DMs from there: the new ones, or the chat with a user, on the lines that
# follow. What itter sends after it, the program shows when that is over. It
# is an OSC sequence no terminal acts on, so nothing shows if it ever reaches
# one.
DM_MARKER = "\x1b]7777;itter-client;{}\x07"


async def handle_dm(shell: "ItterShell", raw_text: str):
    """Hands the DMs to the itter program; with plain ssh, says how to get it."""
    words = raw_text.split()
    target = words[0].lstrip("@") if words else ""
    if not re.fullmatch(r"[a-zA-Z0-9_]{3,20}", target):
        target = ""
    if getattr(shell, "via_program", False):
        if shell._chan:
            shell._chan.write(DM_MARKER.format("dm;@" + target if target else "dm"))
        if target and shell._is_watching_timeline:
            # A chat prints over the watch screen: draw it again, for when it
            # is over. (The new DMs, like help, stay until the next refresh.)
            from . import timeline as timeline_cmd

            await timeline_cmd.refresh_watch_display(
                shell, timeline_page_to_fetch=shell._current_timeline_page
            )
        return
    shell._write_to_channel(
        "\r\nDMs are end-to-end encrypted, so they don't work in plain ssh: they need\r\n"
        "the itter client on your computer. (Same itter, plus DMs!)\r\n"
        "Run this in a terminal on your computer, not in here:\r\n"
        "\r\n"
        f"  {BOLD}{config.ITTER_CLIENT_INSTALL}{RESET}\r\n"
        "\r\n"
        f"It starts itter when it's done. Then type {BOLD}dm{RESET}. Have fun!\r\n"
    )
