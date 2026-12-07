# ssh-unique-key

Automatically manages unique SSH keypairs per host so you can't be tracked by your public key.

**Important disclaimer**
This package is in early stages of development, mistakes can and will happen that might interrupt your workflow or weaken your security stance. While it makes every effort to be as transparent and light touch as possible, it still makes changes to one of the most security-sensitive parts of your home directory - your SSH config. Always keep an eye out on what's going on with your SSH sessions.

## The Problem

Most people use a single SSH keypair across all their servers. That public key becomes a global identifier — it sits in `authorized_keys` on every host you access. Anyone who compromises one server (or has legitimate access to it) can take your public key and:

- Search other compromised hosts' `authorized_keys` for the same key
- Scan the internet (Shodan, Censys) for SSH servers that accept it
- Correlate your access across unrelated systems

Your SSH public key is effectively a tracking token.

## How ssh-unique-key Solves This

- **One key per host.** Every server gets its own unique keypair, generated automatically. Your public key on Server A exists nowhere else — it can't be used to find Server B.
- **Zero friction.** `ssh-new user@host` handles everything: scanning, key generation, deployment, and config. You keep using `ssh` normally.
- **Host identity by key.** As a side benefit, hosts are identified by their cryptographic public key rather than hostname. Rename a server or change its IP — the tool tracks it correctly.
- **Template support.** Use standard keys, hardware tokens (FIDO2/YubiKey), or OpenPubKey (opkssh with OIDC providers) across hosts.
- **Web UI.** Browser-based management with an integrated terminal for interactive operations (hardware key enrollment, opkssh login flows).

## Installation

```bash
./install.sh
```

This installs commands to `~/bin` and stores key data in `~/.ssh/unique_keys`. If `~/bin` is not on your `PATH`, the installer prints the line to add to your shell's startup file (it never edits that file itself), then runs `ssh-doctor` and lists the next steps.

Options:

- `./install.sh uninstall` — remove the commands and the `~/.ssh/config` block (a backup of the config is kept); your keys stay in `~/.ssh/unique_keys`

The installer performs **no network fetches**: all web-UI assets (xterm.js) are vendored in the repo under `lib/ui/vendor/` with SHA-384 hashes recorded in `SHA384SUMS` and verified by `scripts/check vendor`.

The web UI runs on the system Python 3 (≥ 3.10), standard library only — no virtual environment, no `pip install`, ever.

## Quick Start

### Provision a new host

```bash
ssh-new user@example.com
```

Scans the host, creates a unique identity, generates a keypair, pushes the public key, and logs you in.

### Use a hardware key (YubiKey)

```bash
ssh-template create work-yubikey
ssh-template generate-sk work-yubikey
ssh-new --template work-yubikey user@server.com
```

### Use OpenPubKey (opkssh)

```bash
ssh-template create my-opk
ssh-template generate-opk my-opk   # Supports 'google', 'gitlab', 'microsoft' shortcuts
ssh-new --template my-opk user@server.com
```

### Connect to legacy devices

```bash
ssh-new --legacy user@old-cisco-router
```

Enables deprecated algorithms (DSA, RSA-SHA1, CBC ciphers) only for that specific host, keeping your global SSH config secure.

## Commands

| Command | Description |
| :--- | :--- |
| `ssh-new` | Scan host, create identity, generate keys, deploy, and connect. Follows your ssh config to reach the host, including a non-default `Port`, `HostName`, and `ProxyJump`/`ProxyCommand` (OpenSSH 8.5+). Refuses if a known host's keys changed (see `ssh-host-rotate`). If the key cannot be copied (no working key or password, or Ctrl-C), it prints the one command to run on the server, then `ssh-new user@host` again finishes the setup. When both your OpenSSH and the server take the post-quantum hybrid `ssh-mldsa44-ed25519`, the new login is moved to it straight away (through `ssh-user-rotate`, so the hybrid key must log in before the first key is removed). |
| `ssh-del` | Remove your key for `user@host` from the server's `authorized_keys`, then delete it locally. When it was the last login on the host, the host is forgotten too. `--keep-remote` deletes locally only. |
| `ssh-conf` | Show, set or remove a host's own SSH options: `ssh-conf myhost Port 2222`, `ssh-conf myhost LocalForward 8080 localhost:80`, `ssh-conf myhost --remove Port`. Checked with ssh before it is written; cannot loosen the host-key pin. |
| `ssh-template` | Manage key templates (standard, hardware, or OpenPubKey). |
| `ssh-host-rotate` | Accept new host keys for a provisioned host after it was reinstalled or re-keyed. Shows old and new fingerprints and asks you to confirm (or `--expect <fingerprint>` verified out of band); your keys for the host are kept. `--accept-added` takes keys a server only gained (e.g. a new algorithm after an upgrade) without a prompt: it learns them over a login verified with the stored keys, where the server proves it holds each one. |
| `ssh-user-rotate` | Rotate identity keys — one (`user@host`), per host (`--host`), or all (`--all`) — to the strongest type each host accepts, including the post-quantum hybrid `ssh-mldsa44-ed25519` where both your OpenSSH and the server support it. `--upgrade` limits it to keys that would get stronger; `--dry-run` shows the plan. `--host`/`--all` ask before rotating (or take `--yes`). |
| `ssh-template-rotate` | Replace a template's keys on every server whose logins use it, all or nothing: the old key is removed only after every server accepted the new one. `--dry-run` lists the logins. Hardware-key and OpenPubKey templates are refreshed differently (new key or new sign-in). |
| `ssh-backup` | Archive the key store, encrypted with GnuPG (passphrase, or `--recipient` for a GnuPG key). Plaintext only with an explicit `--no-encrypt`. The file is private (0600) and never overwrites an existing one. |
| `ssh-restore` | Restore a backup, also onto another machine or user. The archive is checked before anything is replaced, and the current store is kept as `unique_keys.pre-restore-<time>`. |
| `ssh-history` | View the operations log (recent entries by default; `keys <host>`, `templates`). |
| `ssh-list` | List your hosts, their names, and your key on each: type, age, and anything that needs attention (weak key, not pinned, unfinished rotation); post-quantum keys are marked. `ssh-list <host>` shows one host in detail; `--weak`, `--upgradable` (below the top of the ladder) and `--json` (with each key's rank) are available. |
| `ssh-doctor` | Check that the installation is healthy — your ssh client, the `~/.ssh/config` block, and the key store — and say how to fix anything it finds. Changes nothing. |
| `ssh-ui` | Launch the web-based management interface. |

All commands take `-h` for help, `-v` for verbose output and `-V` for the version, as `ssh` does.

## Web UI

Start the web UI:

```bash
ssh-ui
```

Starts a local web server on a random port (localhost only). A URL with a one-time authentication token is printed on startup. The token is exchanged for an HTTP-only cookie on first visit, then stripped from the URL.

Features:

- **Dashboard** — overview of all host identities, their users, and keys. Connect, rotate, or delete directly from the browser.
- **Templates** — create and manage key templates. Hardware key enrollment and opkssh login run in an embedded terminal.
- **History** — searchable log of all operations.

The embedded terminal is vendored xterm.js over the browser-native `WebSocket`, speaking to a hand-rolled RFC 6455 server in the stdlib Python backend — no socket.io, no web framework. It handles the interactive workflows (YubiKey touch prompts, OIDC browser login for opkssh) that would otherwise require the CLI.

## Architecture

All data lives under `~/.ssh/unique_keys`:

```text
~/.ssh/unique_keys/
  host-uuid/<sha256-hash>/    # One directory per host, named by host key hash
    config                    # Host-specific SSH config
    known_host_keys           # Stored host public keys
    <user>/                   # Per-user keypairs
  by-key/<key-hash>   ->      # Index by host public key (looked up at connect time)
  by-host/<hostname>  ->      # Symlinks by hostname (what ~/.ssh/config follows)
  conn/                       # Short-lived per-connection links; safe to delete
  templates/<name>/           # Key templates
  config-top.d/               # User config overrides (loaded first)
  config-bottom.d/            # Global defaults (loaded last)
  history.jsonl               # Operations log (one JSON object per line)
  SCHEMA                      # Layout version (2); ./install.sh upgrades older stores
```

Your `~/.ssh/config` gets these includes:

```text
Include config-top.d/*              # Your overrides
Include by-host/%h/pinned.conf      # A name we know: key pin, own identity, no agent
IdentityFile by-host/%h/%r/identity # Fallback for hand-made, unpinned entries
Match final !tagged ssh-unique-key-pinned exec "ssh-unique-key-conn reset %C"
    # (skipped entirely for a name that is already pinned above)
    KnownHostsCommand ssh-unique-key-conn known … %K …   # Look the host KEY up
    IdentityFile conn/%C/1 … conn/%C/4                   # filled once the key is known:
    IdentityAgent conn/%C.a                              #  a host we know → its own key;
                                                         #  any other host → what plain ssh would use
Match all
Include config-bottom.d/*           # Global defaults
```

### How a host is looked up and verified

**By name.** `by-host/<name>` points at the host's directory. Its generated `pinned.conf` tells SSH to verify the server against exactly the host keys stored when you ran `ssh-new` — not your general `known_hosts` — with strict checking on, to use that host's unique key, and to leave your agent out of it. A server presenting any other key is refused.

**By host key.** A host is the same host whatever you call it. While SSH verifies a server, a small helper looks its host key up in the store. If the key belongs to a host you provisioned, SSH accepts it, logs in with that host's own key, and remembers the new name — no need to run `ssh-new` again for an alias, another address or a renamed machine.

**Everything else is plain SSH.** For a server that is not in the store, your ordinary keys in `~/.ssh` and your ssh-agent work as they always did, and `known_hosts` decides whether you trust it. A provisioned host is never shown those keys: it sees its own key and nothing else, even if that key is refused.

If you list a key for every host in your own config (`IdentityFile ~/.ssh/work`), SSH will offer it to provisioned hosts too. The installer points such lines out and shows how to keep the key for ordinary hosts only.

The installer asks your `ssh` to parse this block before writing it, keeps a timestamped backup of `~/.ssh/config`, and upgrades the block from older versions in place. Re-run `./install.sh` after updating. On an SSH older than 8.5 the host-key lookup is left out and hosts are found by name only.

## Security Model

### Anti-Tracking

The core goal. Each host gets a unique keypair, so your public key on one server can never be correlated with your access to any other server. There is no shared identifier across hosts.

### Blast Radius Reduction

A compromised key on Server A gives the attacker access to Server A only. The key exists nowhere else — no other server's `authorized_keys` contains it, and no internet scan (Shodan, Censys) can find your other servers using it.

### MITM Protection

`ssh-new` stores the server's full public key set on first contact. Every later `ssh` to that host is verified against exactly those keys, and `ssh-new` re-scans and diffs them on subsequent runs (adding users, updating aliases). If they've changed, the connection is refused.

When a server's keys change for a legitimate reason (reinstalled, keys regenerated), check the new fingerprint with the server itself — its console, your provider's dashboard, or its administrator — and accept it:

```bash
ssh-host-rotate --dry-run myserver            # show old and new fingerprints
ssh-host-rotate myserver                      # confirm by typing the host name
ssh-host-rotate --expect SHA256:… myserver    # or: accept only this verified key
ssh-host-rotate --accept-added myserver       # the server only gained keys: learn them, proven
```

Your keys for each user on the host are kept, and every name that points at the host moves with it.

### Legacy Device Isolation

The `--legacy` flag injects deprecated algorithms only into the specific host's config file, not your global SSH configuration. Your security posture for modern hosts is unaffected.

### Hardware Tokens and OpenPubKey

- `generate-sk` creates FIDO2/U2F-backed keys (`ed25519-sk`) requiring physical touch.
- `generate-opk` integrates with OpenPubKey via opkssh. `ssh-new` validates certificates and triggers `opkssh login` (with optional issuer) when sessions expire, verifying the credential was updated before connecting.

## Development

Design and threat model live in [ARCHITECTURE.md](ARCHITECTURE.md); the phased refactor plan in [REFACTOR.md](REFACTOR.md).

- `scripts/check` — run all local validation (or a stage: `syntax`, `lint`, `vendor`, `tests`, `secrets`). CI runs exactly this script.
- `scripts/install-hooks` — opt-in pre-push hook that runs `scripts/check`.
- `scripts/vendor-update` — the only sanctioned way to bump vendored JS: fetches pinned versions, cross-checks two CDNs byte-for-byte, rewrites `lib/ui/vendor/SHA384SUMS`. See `lib/ui/vendor/PROVENANCE`.

## License

See [LICENSE](LICENSE) for details.
