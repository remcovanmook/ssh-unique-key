# ssh-unique-key

**Stop leaving the same SSH public key on every server you touch.**

`ssh-unique-key` gives every host its own SSH keypair, automatically. Templates cover groups of hosts, a local web UI (`ssh-ui`) shows everything in one place, and each key can be moved to a stronger algorithm (up to the post-quantum hybrid) one host at a time. It all runs on plain OpenSSH: it never wraps, aliases or replaces the `ssh` command.

- **One key per host:** every server gets its own keypair by default. The public key on one server exists nowhere else, so it can't be used to link that server to your other servers, client environments or Git forges. A leaked key opens one host, not all of them.
- **Templates for roles and groups:** when hosts should share a key, make a template for them: a FIDO2/YubiKey hardware key for work hosts, a single key for a project fleet you deploy with Ansible or Terraform, or an OpenPubKey (`opkssh`) OIDC identity. Rotate it across the group with one command.
- **Plain OpenSSH:** works with `ssh`, `scp`, `rsync`, `git` and Ansible through standard `Include` and `Match` blocks in `~/.ssh/config`. Hosts you haven't provisioned behave exactly as before.
- **Local web UI (`ssh-ui`):** see every host, login and key algorithm at a glance; connect, rotate or delete keys; and open live sessions in an embedded terminal.
- **No dependencies to install:** a Bash backend (`bin/`), a server written in standard-library Python (`lib/ssh_ui/`) and a plain-JavaScript UI (`lib/ui/`). No `pip`, no `npm`, no cloud account, no database, no background daemon.

> **Important disclaimer**
> This package is in early stages of development. Mistakes can and will happen that might interrupt your workflow or weaken your security. It tries to be as transparent and light-touch as possible, but it still changes one of the most security-sensitive parts of your home directory: your SSH config. Always keep an eye on what your SSH sessions are doing.

## Why ssh-unique-key?

### 1. One key per host, so your public key can't track you

The usual SSH workflow makes one keypair and copies the same public key into `authorized_keys` on every server, jump host and Git forge you use. That public key becomes a permanent identifier. Anyone who can see it on one machine (or on GitHub, or on a breached server) can:

- search other servers' `authorized_keys` for the same key;
- scan the internet (Shodan, Censys) for SSH servers that accept it;
- link your access across systems that have nothing to do with each other.

And if that one key leaks, every server that trusts it is exposed.

`ssh-unique-key` makes one key per host the easy path. It identifies each server by the hash of its host key, not by its name. It pins those host keys (`pinned.conf`), so a server presenting any other key is refused. And each provisioned host sees only its own key: never your `ssh-agent`, and never your other keys.

### 2. Templates for roles, projects and automation

One key per host is the default, but some hosts do belong together. `ssh-template` makes a deliberate shared profile for a group:

- **Work and high-security hosts:** a FIDO2/YubiKey hardware-key template (`generate-sk`), so logging in needs a physical touch.
- **Project and automation fleets:** a standard template (`generate-keys`) used only for one project's hosts, for keys you deploy through Ansible, Terraform or cloud-init. The project stays apart from the rest of your servers, and rotating its key everywhere is one command (`ssh-template-rotate`).
- **OIDC, short-lived access:** an OpenPubKey (`opkssh`) template (`generate-opk`) backed by Google, GitLab or Microsoft identities.

### 3. Move to stronger keys, one host at a time

With one key for everything, every server is stuck with the newest algorithm your oldest server accepts. Because each host has its own key here, each one can move up on its own. `ssh-user-rotate` uses the strongest key type each server accepts. The ranking follows OpenSSH's own signature-algorithm preference, which changed in December 2026: ECDSA P-384 now ranks above Ed25519, and P-384 is the new default for `ssh-keygen`. Strongest first:

1. the post-quantum hybrid `ssh-mldsa44-ed25519`, where the server and every ssh on your machine support it
2. ECDSA P-384
3. Ed25519
4. ECDSA P-256, then P-521 (OpenSSH ranks P-521 below P-256)
5. RSA (3072 bits or more ranks above smaller RSA)

A key type is used only when **every** ssh on your machine can load it: each `ssh` on your `PATH`, and `/usr/bin/ssh`, which some tools run directly. On macOS with Homebrew's OpenSSH, Homebrew's ssh can make post-quantum keys but Apple's `/usr/bin/ssh` cannot load them. A login with such a key would ask for a password whenever Apple's ssh runs. `ssh-doctor` warns about any such key, and `ssh-user-rotate user@host` replaces it with the strongest type every ssh here can use. When a stronger type is passed over for this reason, `ssh-user-rotate`, `ssh-new` and `ssh-doctor` say so and name the ssh. (Apple's OpenSSH 10.5 has the hybrid only as `ssh-mldsa44-ed25519@openssh.com`, an older name that neither Homebrew's ssh nor OpenSSH 10.6 servers accept, so it does not count.) If you really use only one ssh, name it in `SSHUK_SSH_CLIENTS` (a colon-separated list of paths). `ssh-user-rotate --type <type>` moves a login to exactly the type you name, including a weaker one.

ECDSA keys are always generated with an explicit curve (P-384 where the server accepts it), not left to `ssh-keygen`'s default, which differs between OpenSSH versions. OpenSSH's newer hybrid, ML-DSA-87 with P-384 (`ssh-mldsa87-p384`), is recognised and shown as post-quantum, but isn't generated while OpenSSH leaves it switched off by default.

`ssh-user-rotate --all --upgrade --dry-run` shows which logins can move up. Old devices that need deprecated algorithms get them only in their own host config (`ssh-new --legacy`).

### 4. See everything without reading `~/.ssh/config`

Unique keys per host rarely survive hand-editing a 300-line `~/.ssh/config`. Here you never edit it by hand: the installer adds one fixed block, and the store does the rest. `ssh-list` and the `ssh-ui` dashboard show every host, its names, and the type and age of each login key. Post-quantum keys are marked, and weak ones are flagged. Per-host options go through `ssh-conf`.

## Quick Start

```bash
git clone https://github.com/remcovanmook/ssh-unique-key
cd ssh-unique-key
./install.sh
```

The installer adds the commands to `~/bin` and keeps key data in `~/.ssh/unique_keys`. It makes **no network calls**. It has `ssh` parse the new `~/.ssh/config` block before writing it, keeps a timestamped backup of the old config, and then runs `ssh-doctor`. If `~/bin` isn't on your `PATH`, it prints the line to add to your shell's startup file (it never edits that file itself). `./install.sh uninstall` removes the commands and the config block and keeps a backup of the config. Your keys stay in `~/.ssh/unique_keys`.

Provision your first host:

```bash
ssh-new user@example.com
```

This scans the host, pins its host keys, generates a keypair for this login, copies the public key to the server and logs you in. From then on, just use `ssh user@example.com` as usual.

Or start the web UI:

```bash
ssh-ui
```

### Use a hardware key (YubiKey)

```bash
ssh-template create work-yubikey
ssh-template generate-sk work-yubikey
ssh-new --template work-yubikey user@server.com
```

### Use OpenPubKey (opkssh)

```bash
ssh-template create my-opk
ssh-template generate-opk my-opk   # 'google', 'gitlab' and 'microsoft' are shortcuts
ssh-new --template my-opk user@server.com
```

### Connect to legacy devices

```bash
ssh-new --legacy user@old-cisco-router
```

This enables deprecated algorithms (SHA-1 key exchange, `ssh-rsa` host and user keys, CBC ciphers) for that one host only, and `ssh-new` uses them from its first connection, the host-key scan included. Only algorithms your OpenSSH still has are named: DSA, removed in OpenSSH 10, is left out. Your global SSH config stays secure.

An old device often accepts only passwords. `ssh-new` then stops before changing anything and says what the server offers: enable key login on the device first (on many switches, a per-user authentication-type setting), then run it again.

### Example: move your logins to the strongest key each host takes

```bash
ssh-backup                                  # 1. take an encrypted snapshot first
ssh-user-rotate --all --upgrade --dry-run   # 2. see which logins would get a stronger key
ssh-user-rotate --all --upgrade             # 3. rotate them (asks before it starts)
ssh-list --upgradable                       # 4. what is still below the top of the ladder
```

Each new key has to log in before the old one is removed from the server.

## Commands

| Command | Description |
| :--- | :--- |
| `ssh-new` | Scan host, create identity, generate keys, deploy, and connect. Follows your ssh config to reach the host, including a non-default `Port`, `HostName`, and `ProxyJump`/`ProxyCommand` (OpenSSH 8.5+). Refuses if a known host's keys changed (see `ssh-host-rotate`). If the key cannot be copied (no working key or password, or Ctrl-C), it prints the one command to run on the server, then `ssh-new user@host` again finishes the setup. When the server and every ssh on this machine take the post-quantum hybrid `ssh-mldsa44-ed25519`, the new login is moved to it straight away (through `ssh-user-rotate`, so the hybrid key must log in before the first key is removed). |
| `ssh-del` | Remove your key for `user@host` from the server's `authorized_keys`, then delete it locally. When it was the last login on the host, the host is forgotten too. `--keep-remote` deletes locally only. `ssh-del --name <name>` removes only that name from its host and keeps its logins (not the host's last name; a name that still reaches the same server comes back when you connect with it). `--json` prints the result as one JSON object. |
| `ssh-conf` | Show, set or remove a host's own SSH options: `ssh-conf myhost Port 2222`, `ssh-conf myhost LocalForward 8080 localhost:80`, `ssh-conf myhost --remove Port`. Checked with ssh before it is written; cannot loosen the host-key pin. |
| `ssh-template` | Manage key templates (standard, hardware, or OpenPubKey). `generate-keys` makes ed25519, ECDSA P-384 and RSA-4096 keys, all or nothing; `remove` is refused while logins use the template. `--json` prints one result object. |
| `ssh-host-rotate` | Accept new host keys for a provisioned host after it was reinstalled or re-keyed. Shows old and new fingerprints and asks you to confirm (or `--expect <fingerprint>` verified out of band); your keys for the host are kept. `--accept-added` takes keys a server only gained (e.g. a new algorithm after an upgrade) without a prompt: it learns them over a login verified with the stored keys, where the server proves it holds each one. |
| `ssh-user-rotate` | Rotate identity keys — one (`user@host`), per host (`--host`), or all (`--all`) — to the strongest type each host accepts, including the post-quantum hybrid `ssh-mldsa44-ed25519` where the server and every ssh on this machine support it. `--upgrade` limits it to keys that would get stronger (or that some ssh here cannot load); `--type <type>` moves to exactly that type, weaker ones included; `--dry-run` shows the plan. `--host`/`--all` ask before rotating (or take `--yes`). |
| `ssh-template-rotate` | Replace a template's keys on every server whose logins use it, all or nothing: the old key is removed only after every server accepted the new one. `--dry-run` lists the logins. Hardware-key and OpenPubKey templates are refreshed differently (new key or new sign-in). |
| `ssh-backup` | Archive the key store, encrypted with GnuPG (passphrase, or `--recipient` for a GnuPG key). Plaintext only with an explicit `--no-encrypt`. The file is private (0600) and never overwrites an existing one. |
| `ssh-restore` | Restore a backup, also onto another machine or user. The archive is checked before anything is replaced, and the current store is kept as `unique_keys.pre-restore-<time>`. |
| `ssh-history` | View the operations log (recent entries by default; `keys <host>`, `templates`). |
| `ssh-list` | List your hosts, their names, and your key on each: type, age, and anything that needs attention (weak key, not pinned, unfinished rotation); post-quantum keys are marked. `ssh-list <host>` shows one host in detail; `--weak`, `--upgradable` (below the top of the ladder) and `--json` (with each key's rank) are available. |
| `ssh-doctor` | Check that the installation is healthy — your ssh client, the `~/.ssh/config` block, and the key store — and say how to fix anything it finds. Changes nothing. |
| `ssh-ui` | Launch the web-based management interface. |

All commands take `-h` for help, `-v` for verbose output and `-V` for the version, as `ssh` does.

For scripts, every command that changes something takes `--json`. Then stdout carries only JSON, one object per line: events as the command goes (`{"event":"installed",...}`), and last, always, the result (`{"event":"result","ok":true,...}`; on failure `"ok":false` with `"error"`). Everything meant for a person goes to stderr. `ssh-new --json` sets up the login without connecting. This holds for `ssh-new`, `ssh-conf`, `ssh-host-rotate`, `ssh-template-rotate`, `ssh-backup`, `ssh-restore` and `ssh-history`; `ssh-del`, `ssh-template`, `ssh-user-rotate` and `ssh-list` print their own JSON shapes, described in their `-h`.

## Web UI

`ssh-ui` starts a local web server on a random port, bound to `127.0.0.1` only. A URL with a one-time authentication token is printed on startup. The token is exchanged for an HTTP-only cookie on first visit, then stripped from the URL.

Features:

- **Dashboard** — overview of all host identities, their users, and keys. Connect, rotate, or delete directly from the browser.
- **Templates** — create and manage key templates. Hardware key enrollment and opkssh login run in an embedded terminal.
- **History** — the operations log, newest first.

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

- `scripts/check` — run all local validation (or a stage: `syntax`, `lint`, `vendor`, `tests`, `fixtures`, `secrets`). CI runs exactly this script.
- `scripts/install-hooks` — opt-in pre-push hook that runs `scripts/check`.
- `scripts/vendor-update` — the only sanctioned way to bump vendored JS: fetches pinned versions, cross-checks two CDNs byte-for-byte, rewrites `lib/ui/vendor/SHA384SUMS`. See `lib/ui/vendor/PROVENANCE`.

## License

Apache 2.0 — see [LICENSE](LICENSE).
