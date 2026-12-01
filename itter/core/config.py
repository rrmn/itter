# /config.py
import os
import sys
from dotenv import load_dotenv
import importlib.resources

# --- Resources ---
BANNER_FILE = importlib.resources.files("itter.resources").joinpath("itter_banner.txt")

# --- Constants ---
EET_MAX_LENGTH = 180
SSH_HOST_KEY_PATH = "./ssh_host_key"
MIN_TIMELINE_PAGE_SIZE = 1
MAX_TIMELINE_PAGE_SIZE = 30
DEFAULT_TIMELINE_PAGE_SIZE = 10
WATCH_REFRESH_INTERVAL_SECONDS = 15
SIDEBAR_WIDTH = 25
SIDEBAR_SCROLL_STEP = 3

# --- Environment Loading ---
load_dotenv(override=True)

ITTER_DEBUG_MODE = os.getenv("ITTER_DEBUG_MODE", "False").lower() == "true"

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")  # Should be SERVICE_ROLE key
SUPABASE_WSURL = os.getenv("SUPABASE_WSURL")
SSH_HOST = os.getenv("SSH_HOST", "0.0.0.0")
SSH_PORT = int(os.getenv("SSH_PORT", "8022"))
IP_HASH_SALT = os.getenv("IP_HASH_SALT")
# The relay for end-to-end encrypted DMs (itter-cli) runs next to this app and
# listens on this machine only, e.g. "127.0.0.1:8080". With this set, the DM
# client reaches it through this SSH port (see itter/ssh/dm_gate.py). Leave
# it empty to keep that entrance closed.
DM_RELAY_ADDR = os.getenv("DM_RELAY_ADDR", "")
# How many DM clients may be connected from one address at the same time.
# Raise it if this app sits behind a proxy that makes every client look like
# the same address.
DM_MAX_PER_ADDRESS = int(os.getenv("DM_MAX_PER_ADDRESS", "32"))


# --- Validation ---
def validate_config():
    missing_env = []
    for var, name in [
        (SUPABASE_URL, "SUPABASE_URL"),
        (SUPABASE_KEY, "SUPABASE_KEY"),
        (SUPABASE_WSURL, "SUPABASE_WSURL"),
        (IP_HASH_SALT, "IP_HASH_SALT"),
    ]:
        if not var:
            missing_env.append(name)

    if missing_env:
        sys.stderr.write(
            f"[FATAL ERROR] Missing environment variables: {', '.join(missing_env)}\n"
        )
        sys.exit(1)

    if not os.path.exists(SSH_HOST_KEY_PATH):
        sys.stderr.write(
            f"[FATAL ERROR] SSH host key not found at {SSH_HOST_KEY_PATH}\n"
        )
        sys.stderr.write(
            f'Generate it using: ssh-keygen -t ed25519 -f {SSH_HOST_KEY_PATH} -N ""\n'
        )
        sys.exit(1)

# How people get the itter program (cmd/itter in this repo). DMs are end-to-end
# encrypted on the user's own computer, so they need it; `dm` shows this to
# anyone who is connected with plain ssh. itter.sh/install redirects to
# install.sh of the newest release, which installs itter and starts it.
ITTER_CLIENT_INSTALL = os.getenv(
    "ITTER_CLIENT_INSTALL",
    "curl -fsSL https://itter.sh/install | sh",
)
