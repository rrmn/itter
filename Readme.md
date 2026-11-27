> PRs very welcome!

# itter.sh - Social Media for Purists

itter.sh is a minimalist Social Media platform accessible exclusively via terminal.

It uses Python with `asyncssh` for the server and Supabase for the backend database and real-time updates.

## Features

*   **SSH-Only Access**: Login and interact entirely through your SSH client.
*   **Public Key Authentication**: Secure access using SSH keys.
*   **User Registration via SSH**: `ssh register:yourdesiredusername@app.itter.sh`
*   **Eets**: Post short messages (up to 180 characters).
*   **Timelines**:
    *   View your personal timeline (`#mine`: your eets + eets from users you follow).
    *   View all public eets (`#all`).
    *   View eets by specific users (`@username`).
    *   View eets by channel/hashtag (`#channelname`).
    *   Paginated static timelines.
    *   Live, auto-updating timelines (`watch` command).
*   **Follow/Unfollow Users**.
*   **User Profiles**: View basic stats (eet count, followers, following).
*   **Profile Editing**: Update display name and email.
*   **Real-time Updates**: Live timelines get new eets pushed via Supabase Realtime.

## Direct messages

Private, end-to-end encrypted DMs need the itter program on the user's own
computer ([itter-client](https://github.com/rrmn/itter-client)):

```sh
curl -fsSL https://itter.sh/install | sh
```

That installs the program and starts it; from then on it is `itter`.
(`itter.sh/install` redirects to `install.sh` of the newest release.) It shows
this app exactly as `ssh` does and adds the DMs: the command `dm`
(or Ctrl-]) opens them. They cannot live in this app itself: whatever is
typed into an SSH session passes through the server in the clear, and the
keys have to stay on the user's device. The program says who it is in its
SSH version string, and for it `dm [@user]` answers with a marker that opens
its DM view (`itter/ssh/commands/misc.py`); with plain ssh, `dm` explains how
to get the program (`ITTER_CLIENT_INSTALL` in `.env` changes that line).

This app only lets the program's DMs through. With `DM_RELAY_ADDR` set (for
example `DM_RELAY_ADDR=127.0.0.1:8081` in `.env`), the SSH user `dm` needs no
login, gets no shell, and can open channels to one destination only. Those
are piped to the DM relay (`itter-relay -proxy-protocol`, from itter-client),
which runs on this machine, authenticates every request itself and stores
ciphertext only. Without `DM_RELAY_ADDR` the entrance is closed and nothing
changes. The code is in `itter/ssh/dm_gate.py`.

```sh
python -m unittest tests.test_dm_gate tests.test_dm_command -v   # the entrance and `dm`
python -m tests.dm_gate_server             # an SSH server with only that entrance, no database
                                           # (--user NAME --user-key FILE: one account can log in)
```

## SSH key exchange

`requirements.txt` asks for asyncssh 2.24.1 or newer: from 2.24 on it offers
the post-quantum key exchange (`mlkem768x25519-sha256`) without extra
libraries. Recent OpenSSH clients warn on every login when a server does not
have it. An environment that was made earlier keeps its old asyncssh until it
is upgraded:

```sh
pip install -U "asyncssh>=2.24.1,<3.0.0"   # brings the cryptography release it needs
```

The tests above say whether the server offers it.
