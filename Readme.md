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

*   **End-to-end encrypted DMs**: via the [itter client](https://github.com/rrmn/itter-client). Get it with `curl -fsSL https://itter.sh/install | sh` (installs it and starts it).
*   **Same itter, plus DMs**: the client shows this app just like ssh does. `dm` shows the new DMs, `dm @user` is the chat with them, in the same terminal; `exit` comes back.
*   **Why not in here?**: anything typed into an SSH session passes the server in the clear. The keys have to stay on the user's computer.
*   **How it's wired**: the client says who it is in its SSH version string, and `dm [@user]` answers it with a marker that hands it the terminal for the DMs (`itter/ssh/commands/misc.py`). In `watch`, more markers say where the names in the sidebar are, and the client writes the number of new DMs next to them (`_souls_markers` in `itter/ssh/commands/timeline.py`). itter never learns about DMs. With plain ssh, `dm` says how to get the client (`ITTER_CLIENT_INSTALL` in `.env` changes that line).
*   **The DM entrance**: with `DM_RELAY_ADDR` set (e.g. `DM_RELAY_ADDR=127.0.0.1:8081` in `.env`), the SSH user `dm` gets no login and no shell, just channels to the DM relay (`itter-relay -proxy-protocol`, from itter-client). The relay runs on this machine, checks every request itself and stores ciphertext only. Without `DM_RELAY_ADDR`, the entrance stays closed. Code: `itter/ssh/dm_gate.py`.

```sh
python -m unittest tests.test_dm_gate tests.test_dm_command -v   # the entrance and dm
python -m tests.dm_gate_server             # an SSH server with just that entrance, no database
                                           # (--user NAME --user-key FILE: one account can log in)
```

## SSH key exchange

`requirements.txt` asks for asyncssh 2.24.1+, which offers the post-quantum key exchange (`mlkem768x25519-sha256`), so recent OpenSSH clients stop warning on every login. An older environment keeps its old asyncssh until you upgrade it:

```sh
pip install -U "asyncssh>=2.24.1,<3.0.0"   # brings the cryptography release it needs
```

The tests above check that the server offers it.
