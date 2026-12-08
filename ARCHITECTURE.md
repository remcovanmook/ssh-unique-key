# Architecture

This document describes the design of `ssh-unique-key` in enough detail to audit it. It complements the high-level "Architecture" section in [README.md](README.md), which is intentionally brief.

The tool does not implement cryptography. It orchestrates `ssh-keygen`, `ssh-keyscan`, `ssh-copy-id`, OpenSSH itself, and (optionally) `opkssh`. The bespoke part — and therefore the part that must be airtight — is the *protocol around* those primitives: how identities are derived, where keys live on disk, how SSH is configured to find them, and how MITM detection works.

A second design pillar is **dependency minimisation.** Every external package is supply-chain surface. Python code targets stdlib only; JavaScript is vendored, version-pinned, and checksum-recorded; no `pip install` or remote fetch runs at install time or runtime.

---

## 1. Goals and non-goals

### Goals

1. **Anti-tracking.** A user's public key on host A must never appear on host B. No identifier shared across hosts.
2. **Blast radius reduction.** Compromise of one host yields one keypair; that keypair authenticates to nothing else.
3. **Zero-friction UX.** The user keeps typing `ssh user@host`. Provisioning, deployment, and config injection happen via `ssh-new`; everything else is invisible.
4. **MITM-resistant re-engagement.** After first contact, host identity is pinned and re-verified on every subsequent operation.
5. **Optional hardware-token and OpenPubKey paths.** YubiKey/FIDO2 and opkssh-issued certificates compose with the per-host model via templates. Hardware-bound keys also provide the only path to "private material that does not live under `$HOME`" — important when the X1 platform gate is unavailable.
6. **Minimal supply-chain surface.** Zero pip dependencies; vendored JavaScript with recorded checksums; no install-time or runtime network fetches for code. Every line of code shipped is either in the repo (and reviewable in `git log`) or in the system's `python3` / OpenSSH / bash distribution.

### Non-goals

- **Not a CA.** We do not sign certificates; opkssh does.
- **Not a key escrow.** Backups are explicit and user-driven. `ssh-backup` encrypts with GnuPG by default (the tar stream goes straight into `gpg`; no plaintext copy touches disk) and writes a plaintext archive only when asked to with `--no-encrypt`. `ssh-restore` treats an archive as untrusted input: it checks every member (all under `unique_keys/`, no `..`, no absolute paths, only files, directories and symbolic links), extracts into a private staging directory, checks that every link stays inside the store (rewriting absolute links from the source machine), and only then swaps it in, keeping the previous store aside. Pin files and the key index are rebuilt for the new location. (W14.)
- **Not a replacement for `ssh-agent`.** Keys live unencrypted on disk because they have to (legacy device support, hands-free provisioning). Users wanting passphrase-protected keys do not gain that from this tool.
- **Not a defence against same-user code with ordinary filesystem access.** See §2 X1. This is a deliberate platform gate, not a missing feature.
- **Not a generic web framework.** The web UI is stdlib Python + vendored JS. We will not grow it into anything that requires a dependency tree.

---

## 2. Threat model

| ID | Adversary | Capability | What we defend against |
| --- | --------- | ---------- | ---------------------- |
| A | Remote-server admin / partial server compromise | Read `authorized_keys` on one host they control, and observe every key ssh offers when the user connects | Cannot correlate the captured public key to any other host — per-host uniqueness makes the key worthless beyond that one server. A provisioned host is offered its own key and nothing else: no agent, no `~/.ssh/id_*` (§6) |
| B | Mass scanner (Shodan, Censys, internet-wide SSH probes) | Snapshot of public-facing SSH server keys and accepted auth | Cannot search by public key to find other servers belonging to the same user |
| C | On-path MITM during an existing host's reconnection | Substitute host keys | `ssh-new` and every later plain `ssh host` (through the host's generated `pinned.conf`, §6) pin to the stored host keys; mismatch aborts the operation. Every connection `ssh-new`/`ssh-user-rotate` makes themselves (`ssh-copy-id`, key verification, the post-provision `ssh`) is pinned to the stored scan via `UserKnownHostsFile` + `StrictHostKeyChecking=yes` — never `accept-new`, which would both accept an unscanned key and write it into the default `known_hosts` |
| D | Local non-malicious footgun | User shares screenshot, runs a backup tool, `find` over `$HOME` | Keys are siloed under `~/.ssh/unique_keys/` (not the conventional `id_rsa`); 0700/0600 perms throughout |
| E | Web UI cross-origin attacker | Malicious page tries to drive the local UI server | Server binds to 127.0.0.1 only; random port; auth via one-time URL token exchanged for HTTP-only `SameSite=Strict` cookie; every request that changes something and every WebSocket upgrade must carry the UI's own `Origin` (`http://127.0.0.1:<port>` or `http://localhost:<port>`). A page on *another port* of the same host is the same site, so the browser sends it the cookie: the exact-origin check is what refuses it. No CORS headers are sent |
| F | Supply-chain attacker against our dependencies | Compromise pypi/unpkg/npm or our install-time download path | All Python = stdlib; all JS vendored at known versions with recorded SHA-384 checksums; no network fetch at install/runtime; CI verifies vendored files match recorded hashes |

### Out-of-scope adversaries

| ID | Adversary | Why out of scope |
| --- | --------- | ---------------- |
| X1 | Local same-user code with ordinary filesystem access (including AI coding agents, well-meaning automation, accidental `tar` of `$HOME`) | A user-mode design that keeps private key files on disk cannot defend against arbitrary code running as the user. This is a **deliberate platform gate**, not an oversight — if it matters in your environment, the answer is platform-level isolation (separate user accounts, OS sandboxing) or hardware-bound keys via `ssh-keygen-sk` templates that push private material out of `$HOME` entirely. We do not attempt encryption-at-rest with in-filesystem unlock material; that approach trades one platform problem for a much larger orchestration surface. |
| X2 | TOFU bypass on first scan | We trust the very first `ssh-keyscan` result. A network-position attacker present at provision time can pin themselves as the "real" host. This is the same trust model OpenSSH gives users on first connect; we do not improve on it |
| X3 | Supply-chain compromise of `opkssh`, OpenSSH, the OS, or the system Python interpreter | Beyond our boundary; we trust the OS distribution |
| X4 | Sophisticated attacker who can read the repo and craft a poisoned vendored JS update | Mitigated by: vendored bumps go through code review, the diff is human-inspectable, and SHA-384 records change visibly in the commit |

### Known weaknesses (tracked for fix; details in `REFACTOR.md`)

- **W1: UUID stability under partial scans.** *(Resolved by lookup, not by derivation.)* The host UUID is `sha256` of the best key (ed25519, else ECDSA, else RSA, compared by exact type), so a scan that misses that key derives a different UUID. That no longer matters: `ssh-new` finds an existing host by its registered name *or by any scanned key in the host-key index* (§7 step 4) before it looks at the derived UUID, and then requires the full stored key set to equal the scan, so a partial scan is refused as a key change and never becomes a second identity. Deriving the UUID from all keys (the option considered in REFACTOR.md) was not taken: every key a server gains (a new algorithm) would move the host's directory, for no gain in safety. Regression test: `tests/bash/test_new_routes.sh`, case W1 (a real server that answers first with three keys, then with only RSA).
- **W2: `--comment` text inside a config line.** *(Resolved.)* The `ssh-new --comment` text was interpolated into a `Match host %h exec "echo -e '…'"` line, filtered only by stripping single quotes and backslashes. In practice no command could be injected — `Match host %h` never matches, because ssh does not expand `%h` in a host pattern, so the `exec` never ran — but for the same reason the notice was never shown, and a double quote in the text broke the line, after which ssh refused every connection to the host. The text now lives in `<host dir>/notice.txt` (one line, ≤ 300 characters, no control characters, mode 0600) and the config carries a constant `Match !final exec "cat '<host dir>/notice.txt' >&2"` that names the file and nothing else (`!final`: shown once; on a final pass `%h` in the block's `Include` is already the `HostName`, so the file may not be read again). `install.sh` converts old lines; `ssh-doctor` flags any left. `ssh-new --no-comment` removes a notice.
- **W3: Triple command-construction.** The same operations are assembled three times: bash CLI argv, Python `subprocess.run` argv, shell-script strings in `launch_terminal_script`. Three opportunities for inconsistent escaping.
- **W4: Inconsistent auth on web UI.** *(Resolved in Phase 1.)* The stdlib rewrite authenticates centrally in the dispatcher: every non-public path (only `/assets`, `/favicon.ico`, `/robots.txt` are public) requires the cookie before routing, and the WebSocket upgrade verifies both the cookie and the UI's own `Origin` before `pty.fork()`. (Until Phase 6 "localhost" meant any port, and POST/DELETE checked no `Origin` at all; `tests/python/test_threat_web.py` found it.)
- **W5: Install-time network fetch with no integrity check.** [install.sh](install.sh) currently `curl`s `xterm@latest` / `socket.io-client@4` from unpkg with no version pin and no hash. This is the largest unmitigated supply-chain hole. Will be replaced by vendored copies committed to the repo.
- **W9: `ssh-host-rotate` and `ssh-template-rotate` referenced undefined helpers** and were unrunnable. *(Resolved: both rebuilt; §7.)*
- **W15: `ssh-new` could silently skip installing the new key.** *(Resolved; §7 step 12.)* When the user's ordinary key already logged in, `ssh-copy-id`'s "already installed?" check succeeded with that key and skipped the install.
- **W16: a re-keyed server under a registered name was provisioned as a new host.** *(Resolved; §7 step 4.)* `ssh-new` looked hosts up only by the UUID derived from the scan, so a completely different key set produced a fresh identity and silently repointed the registered name at it.
- **W19: `ssh-new --legacy` could not reach a legacy host, and its options broke ssh on OpenSSH 10.** *(Resolved.)* The host-key scan used `ssh-keyscan`, which offers only the default algorithms and takes no options, so a host with only SHA-1 key exchange (seen on a 3Com switch) failed as "unreachable". And the `--legacy` block named `ssh-dss`, which OpenSSH 10 rejects as a bad key type, ending every connection to the host. The legacy options are now built from what `ssh -Q` lists, carried on every `ssh-new` connection (`SSHUK_LEGACY`, in `ssh_config_args`), and a legacy scan goes through ssh. `ssh-doctor` fails a host config this ssh will not parse.
- **W18: `ssh-new` provisioned over a hand-made entry.** *(Resolved.)* When `by-host/<name>` was a folder made by hand, `ln -sfn` put the new host's link *inside* it: the new host got no name and ssh kept using the hand-made key (seen on a router whose host key changed type). `ssh-new` now refuses such a name before it scans anything, saying how to move the folder out of the store; `ssh-doctor` points out links an older `ssh-new` left inside one.
- **W17: `ssh-new` scanned port 22 directly**, ignoring the port, address and jump host ssh would use, and its first probe could stop at an interactive host-key prompt. *(Resolved; §7 steps 2 and 5.)*
- **W14: backups were plaintext and restore trusted the archive.** *(Resolved.)* `ssh-backup` wrote every private key into an unencrypted tarball in `$HOME` with the default mode, while the README called it encrypted. `ssh-restore` extracted the archive straight into `~/.ssh` and left pin files and links pointing at the old machine's paths. See §1 "Not a key escrow".
- **W12: commands could not find their include files when started from `~/bin`.** *(Resolved.)* Introduced when the installer stopped linking `_*.inc.sh` into `~/bin`: every command located its includes next to the name it was started by. Each command now follows its link to its real location first, and the installer test starts every command through its `~/bin` link.
- **W13: `ssh-new` nested a link inside the host directory when re-run for a known name** (`ln -sf` without `-n` on an existing link to a directory). *(Resolved.)* The stray links were enumerated as users by `ssh-user-rotate --all`, which then reported a failure per host. Fixed in `ssh-new`, skipped by every user enumeration, removed by `install.sh`, reported by `ssh-doctor`.
- **W11: the `%K` config block never worked and broke ssh on install.** *(Resolved; see §6 "Why not `%K`".)* Day-to-day connections were silently verified against the ordinary `~/.ssh/known_hosts` instead of the stored keys, for anyone who had hand-removed the fatal lines.
- **W10: `ssh-user-rotate` could lock the user out.** *(Resolved by the rotation rebuild; see §7.)* The original kept the new key in a temp file deleted on exit, removed the old key from the host before the local swap, and "verified" the new key with a login that the old key (offered through the user's own config) could satisfy. It also relied on `ssh-copy-id`, which skips installation when an offered key already logs in.

---

## 3. Trust boundaries

The tool inserts itself between three trust domains and must not weaken any of them.

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                          USER'S MACHINE                                 │
│                                                                         │
│   ┌──────────┐    ┌──────────────────┐    ┌──────────────────────────┐  │
│   │ ssh(1)   │    │ ssh-unique-key   │    │ ~/.ssh/unique_keys/      │  │
│   │ (trusted)│◄──►│ (this tool)      │◄──►│ (filesystem state, 0700) │  │
│   └────┬─────┘    └────────┬─────────┘    └──────────────────────────┘  │
│        │                   │                                            │
└────────┼───────────────────┼────────────────────────────────────────────┘
         │                   │
         ▼                   ▼
    ┌─────────┐         ┌────────────┐
    │ remote  │         │ opkssh /   │
    │ sshd    │         │ OIDC IdP   │
    └─────────┘         └────────────┘
```

- **OpenSSH ↔ this tool:** we communicate exclusively through `~/.ssh/config` `Include` directives and standard token expansion (`%K`, `%h`, `%r`). We never patch OpenSSH, never wrap `ssh`, never intercept its network traffic.
- **This tool ↔ filesystem:** every directory we own is `0700`, every private key `0600`, every public key/log `0644` or `0600`. We never `chmod` outside `~/.ssh/unique_keys/`. We rely on the OS to honour those permissions against other users; against the *same* user, see X1.
- **This tool ↔ remote sshd:** all network actions happen through `ssh-keyscan`, `ssh-copy-id`, and `ssh`. We never speak SSH wire protocol ourselves.
- **This tool ↔ third-party code:** Python = stdlib of the system interpreter. JavaScript = vendored files at `lib/ui/vendor/` with checksums recorded in `lib/ui/vendor/SHA384SUMS`. Nothing fetched at install or runtime.

---

## 4. On-disk schema (formal)

All paths are relative to `$BASE_DIR = ~/.ssh/unique_keys`. The base directory itself is `0700`.

```text
~/.ssh/unique_keys/
├── SCHEMA                              0600  single integer; current = 2
├── host-uuid/                          0700  parent of all host identities
│   └── <sha256>/                       0700  one host identity; <sha256> = §5
│       ├── known_host_keys             0644  sorted ssh-keyscan output (full key set)
│       ├── config                      0600  host-specific ssh_config snippet (user-editable via ssh-conf)
│       ├── known_hosts.pin             0600  generated: stored keys under host pattern "*" (§6)
│       ├── pinned.conf                 0600  generated: pin + identity + Include config (§6)
│       ├── notice.txt                  0600  optional; ssh-new --comment payload (W2 fix)
│       └── <user>/                     0700  one per remote username
│           ├── identity                0600  private key OR symlink → templates/<name>/...
│           ├── identity.pub            0644  public key OR symlink (optional for cert-only)
│           ├── identity.next[.pub]     0600  transient; a rotation in flight (see §7)
│           ├── .rotate.lock/           0700  transient; holds the rotating process's pid
│           └── identity-cert.pub       0644  OPK certificate symlink (OPK templates only)
├── by-key/                             0700  index by host key, read at connect time (§6)
│   └── <sha256("<type> <base64>")> → host-uuid/<sha256>   symlink, one per stored key
├── conn/                               0700  transient per-connection links (§6); safe to delete
│   ├── <%C>/1…4 → identity files             this connection's key slots (§6)
│   ├── <%C>.a   → agent socket               …and agent, for a server not in the store
│   └── <%C>.e   → $SSH_AUTH_SOCK             agent noted before connecting
├── by-host/                            0700  index by hostname (fallback)
│   └── <hostname> → ../host-uuid/<sha256>    symlink
├── templates/                          0700  parent of all key templates
│   └── <name>/                         0700  one template
│       ├── config                      0600  template-wide ssh_config snippet
│       ├── id_ed25519, id_ecdsa, id_rsa       (standard templates)
│       ├── id_ed25519.pub, id_ecdsa.pub, id_rsa.pub
│       ├── id_ed25519_sk, id_ed25519_sk.pub   (hardware-key templates)
│       ├── identity, identity.pub, identity-cert.pub  (OPK templates)
│       ├── .type                       0600  literal "opk" for OPK templates; absent otherwise
│       └── .issuer                     0600  IdP URL for OPK templates (optional)
├── config-top.d/                       0700  user-supplied overrides, loaded first
├── config-bottom.d/                    0700  defaults, loaded last
├── rehost.journal                      0600  transient; "<old UUID> <new UUID>" while ssh-host-rotate moves a host (§7)
├── .rehost.lock/                       0700  transient; holds the running ssh-host-rotate's pid
└── history.jsonl                       0600  one JSON object per line (schema v2)
```

### File-format invariants

- `SCHEMA`: a single line containing the integer schema version. Bumped when on-disk layout changes. Absent file on a store with content ⇒ schema 1 (pre-refactor). Every command that changes the store calls `require_schema` and refuses any other layout — schema 1 ("run ./install.sh"), a newer one ("update ssh-unique-key"), or a damaged file — before touching anything; an empty store gets `SCHEMA` on first use. `install.sh` and `ssh-restore` upgrade schema 1 (`migrate_store`); `install.sh` refuses, before copying anything, to install over a store from a newer version, and `ssh-restore` refuses a backup from one. `ssh-doctor` reports the layout.
- `known_host_keys`: one key per line, format `<hostname> <key-type> <base64-key>`, sorted lexicographically. Comments (`#…`) excluded. The hostname column is informational for identity purposes — equality checks against new scans strip it (`awk '{$1=""; print}'`) — but it is refreshed to the most recent provisioning target on every successful re-verification, because the file doubles as the pinned `UserKnownHostsFile` for provisioning-time connections (see §7).
- `history.jsonl`: one JSON object per line, `{"ts": <ISO8601-UTC>, "user": <local-user>, "action": <verb>, "target": <target>, "details": <string>}`, every field a JSON string, written in one append per entry (`log_event`; the connect helper writes the same shape). Readers skip a line that is not such an object and ignore extra fields. Replaces the pipe-separated `history.log` of schema 1: the upgrade converts every line, in order, a `|` in the details kept as text.
- `.type`: the single literal string `opk` or the file is absent. No other values defined.

### Schema-level weaknesses (numbered for tracking)

- **W6: legacy `history.log` had no `|` escaping.** *(Resolved, schema 2.)* A `|` in the details shifted the columns `ssh-history` showed. Now JSON lines; `ssh-history` shows them in tab-separated columns.
- **W7: no schema version marker** in v1. *(Resolved, schema 2.)* `SCHEMA`, checked by every command that changes the store and reported by `ssh-doctor`; a store from a newer version is refused, not misread.
- **W8: `<base64>` in `by-key/` may contain `/`.** *(Resolved.)* It was worse than surprising: a key whose base64 ends in `/`, or contains `//`, has no usable path, and RSA keys exceeded the 255-character limit for one component and were skipped. Entries are now named `sha256("<type> <base64>")`: 64 hex characters for every key. `install.sh` rebuilds the index.

---

## 5. Identity derivation

### Host UUID

```text
UUID(host) = sha256("<key-type> <base64-key>" of awk_pick_best_key(ssh-keyscan host))
```

Where `awk_pick_best_key` picks in priority order: `ssh-ed25519`, `ecdsa-sha2-nistp{256,384,521}`, `ssh-rsa`, comparing the key-type field exactly. Other types (hardware-backed `sk-…@openssh.com`, the hybrid `ssh-mldsa44-ed25519`, anything newer) are stored and pinned like any key but never chosen for the UUID, so adding such a key to a host does not change its identity. (An earlier version matched these names anywhere in the line, which a type containing them, or the base64 data, could also match.) The input to sha256 is `<key-type> <base64-key>` for the chosen key — the hostname column is stripped, so the identity is derived purely from key material.

**Properties:**

- Stable across hostname/IP changes (the UUID is derived from host keys, not naming).
- Stable across host-key reordering in scan output (we pick by type, not by position).
- **Unstable across partial scans** if the scan returns a strict subset of the host's keys — see W1.
- Collision-resistant under sha256.

### Per-user identity

Per-user identity is a directory `host-uuid/<sha256>/<user>/` containing `identity` and `identity.pub`. The private file is either a real key (generated locally) or a symlink into `templates/<name>/`. We never silently rotate; rotation is an explicit operation (`ssh-user-rotate`, `ssh-template-rotate`).

### Template indirection

Templates exist so that one logical credential (a YubiKey, an opkssh certificate) can authenticate many hosts. Per-user `identity` becomes a relative symlink into `templates/<name>/`. Standard templates use `id_<type>` filenames; OPK templates use `identity`/`identity.pub`/`identity-cert.pub` (because opkssh expects that naming). The `.type=opk` sidecar disambiguates.

---

## 6. SSH config integration

`install.sh` prepends the following block to `~/.ssh/config`:

```text
# --- SSH-UNIQUE-KEY START ---
Include "~/.ssh/unique_keys/config-top.d/*"
Include "~/.ssh/unique_keys/by-host/%h/pinned.conf"
Match final !tagged ssh-unique-key-pinned exec "'~/.ssh/unique_keys/bin/ssh-unique-key-conn' reset %C"
    KnownHostsCommand "~/.ssh/unique_keys/bin/ssh-unique-key-conn" known %I %K %t %H %n %C %r
    IdentityFile "~/.ssh/unique_keys/conn/%C/1"        (… slots 1 to 4)
    IdentityAgent "~/.ssh/unique_keys/conn/%C.a"
Match all
Include "~/.ssh/unique_keys/config-bottom.d/*"
# --- SSH-UNIQUE-KEY END ---
```

(Written with the absolute home path, and quoted so a home directory containing spaces works.)

The block has two halves. The `by-host/%h` line acts on the **name** and is decided when ssh parses its config. The `Match final exec` section acts on the **host key** and is decided while ssh verifies the server; it is described under "Connect-time lookup by host key" below. On an ssh without `KnownHostsCommand` (OpenSSH < 8.5) the installer writes the block without that section and says so; that block instead carries `IdentityFile "…/by-host/%n/%r/identity"` so a hand-made entry's key is still found by name.

A `by-host/<name>/` *directory* (rather than a link) is a hand-made entry with no stored host keys. Its key is offered first for that name (slot 1, see below); host verification is plain ssh's, and such an entry is **not pinned**.

`by-host/<name>` is a symlink to the host's `host-uuid/<sha256>/` directory, so the middle line resolves to that host's generated `pinned.conf`:

```text
Tag ssh-unique-key-pinned
UserKnownHostsFile "<host dir>/known_hosts.pin"
GlobalKnownHostsFile /dev/null
StrictHostKeyChecking yes
UpdateHostKeys no
IdentityAgent none
IdentitiesOnly yes
IdentityFile "<host dir>/%r/identity"
Include "<host dir>/config"
```

### How a plain `ssh host` is pinned

`known_hosts.pin` holds exactly the keys stored at provisioning time, each under the host pattern `*`. Because the file is only ever reached through this one host's `pinned.conf`, the wildcard is scoped to names the user has linked to this host — and it makes the pin hold for every alias, IP address, `HostName` override and port without per-name bookkeeping. With `StrictHostKeyChecking yes` and the system-wide file disabled, ssh accepts those keys and nothing else: a server presenting any other key fails with "Host key verification failed", and nothing is ever learned or written (`UpdateHostKeys no`).

Both generated files are written by `write_host_pin` (in `_ssh-unique-key.inc.sh`), called by `ssh-new` and, for existing hosts, by `install.sh`. They are derived data: `known_host_keys` remains the source of truth.

**Invariants:**

1. `known_hosts.pin` contains only keys from `known_host_keys`, which only two commands write: `ssh-new`, after a successful scan-vs-stored diff, and `ssh-host-rotate`, after the user explicitly accepted the changed keys (§7). An empty or unparseable `known_host_keys` never replaces an existing pin.
2. The pin settings precede `Include config`. ssh keeps the *first* value it sees for a setting, so nothing in the user-editable per-host `config` (or `config-bottom.d`) can loosen them. `config-top.d` is read earlier and can — that is its documented purpose.
3. `IdentityFile` names the host directory directly, so it does not depend on `%h` still being the name the user typed after a `HostName` override.
4. `IdentityAgent none` and `IdentitiesOnly yes` keep ssh from offering a provisioned host anything an agent holds.

### Connect-time lookup by host key

The host key is the identity of a host (§5), but ssh exposes it to configuration in exactly one place: `KnownHostsCommand`, which receives `%K` while the server is being verified. `bin/ssh-unique-key-conn` is that command. It is what makes a provisioned host recognisable under a name that was never provisioned, and what lets every other host behave like plain ssh.

Per connection, keyed by `%C` (ssh's hash of local host, remote host, port, user and jump host):

```text
1. Config parse, final pass:  ssh-unique-key-conn reset %C
      removes conn/%C/ and conn/%C.a left by an earlier connection;
      if SSH_AUTH_SOCK is a live socket, notes it as conn/%C.e
2. ssh connects and receives the server's host key
3. Verification:              ssh-unique-key-conn known HOSTNAME %K %t %H %n %C %r
      h = sha256("<type> <base64>")           (same derivation as the UUID)
      by-key/h exists, inside host-uuid/  →  PROVISIONED HOST
          name registered to a different host?  → say nothing, fill nothing
          else  slot 1 → that host's key for user %r; no other slot, no agent
                register the name in by-host/ if it was not (history: link-name;
                `ssh-del --name` undoes it, so a removed name that still
                reaches this host comes back on the next connection)
                print "<%H> <type> <key>"    (vouch for the key under this name)
      otherwise                            →  NOT OURS
          name registered in by-host/?       → fill nothing
          else  slots 1… → what plain ssh would use for this login:
                  a hand-made by-host/<name>/<user>/identity first, then the
                  IdentityFile list `ssh -G` gives for user@name on the
                  user's config with our block removed (their own lines, or
                  ssh's defaults when they have none), tokens expanded,
                  existing files only
                conn/%C.a → the agent plain ssh would use, if any
                print nothing                (ssh falls back to known_hosts)
4. Authentication: ssh opens the IdentityFile paths and the IdentityAgent
   socket now — after step 3 — so they resolve through the links just made
```

Step 4's ordering is the mechanism: ssh fixes the *paths* when it parses the config, but reads private keys and connects to the agent only when it authenticates.

**Why slots, filled from the top.** ssh reports every configured identity file it tries that does not exist (`no such identity: …`, at its default log level), while a missing file it never reaches is silent. The slots are therefore filled in order and only with files that exist: when a login succeeds, ssh never reaches an empty slot. When every offered key is refused, ssh does go on into the empty slots and reports each (at most three lines, then "Permission denied"); there is no filler a slot could point at that ssh skips silently (`/dev/null` reports "invalid format", a directory a permissions warning).

**Shortcut for pairs already known.** A name that is registered in `by-host/` needs none of this: its `pinned.conf` already fixes the pin, the identity and the agent at parse time. That file therefore sets `Tag ssh-unique-key-pinned`, and the block's section is `Match final !tagged ssh-unique-key-pinned exec …`. ssh tests Match criteria left to right, so for a pinned name the helper is never started and none of the section's lines apply. Measured on the development machine, parsing the config for a pinned name costs the same as with no block at all (7.9 ms against 7.5 ms); for a name that is not pinned the helper adds about 30 ms across its three runs. Since a new name for a provisioned host is registered on first contact, each host/name pair pays that once.

`Tag` and `Match tagged` need OpenSSH 9.4. `install.sh` and `write_host_pin` each ask the installed ssh whether it accepts them; without them the section runs for every connection, with the same results. ssh allows one tag per connection, so a provisioned host cannot also carry a tag from the user's own config.

**Result, by case** (each verified end to end against real sshd servers, reading what each server was shown from its own log — `tests/bash/test_conn_lookup.sh`):

| Server | Name | Outcome | Keys the server is shown |
| --- | --- | --- | --- |
| provisioned | registered to it | login | its own |
| provisioned | never provisioned | login; name registered for next time | its own |
| provisioned, own key refused | registered to it | no login | its own only |
| provisioned | registered to a different host | refused at verification | none |
| not in the store, in `known_hosts` | — | login, classical key or agent | classical |
| not in the store, unknown | — | refused / prompt, as plain ssh | none |

**Classical fallback.** Configuring any `IdentityFile` turns off ssh's built-in default key list, so the slots carry, for a server that is not in the store, exactly the files plain ssh would have used — the user's own `IdentityFile` lines when they have any, ssh's defaults otherwise. A user who names their own keys therefore does not get `~/.ssh/id_*` added for ordinary hosts (an earlier version listed the default names for every ordinary host). A provisioned host is never shown any of these, not even when its own key is refused. A key the user lists in their own config for every host *is* listed for provisioned hosts as well (those lines come after the block); `install.sh` and `ssh-doctor` point such lines out and suggest moving them under `Match !tagged ssh-unique-key-pinned`, which pinned names skip and the helper still reads for ordinary hosts.

**Agent.** Agent keys are offered before file keys, so an agent that is reachable is a leak to a provisioned host no matter what else is configured. The block's `IdentityAgent` therefore points at `conn/%C.a`, which exists only for a server that is not in the store. Which socket it links to is the user's own choice, discovered per host: the `IdentityAgent` their config sets for that name (from the same `ssh -G` call that gives the identity list), else the `SSH_AUTH_SOCK` noted in step 1, else none. Step 1 has to note it because ssh replaces `SSH_AUTH_SOCK` in its own environment once it applies an `IdentityAgent` line.

**What the helper must never get wrong.** Its stdout is read by ssh as trusted `known_hosts` lines, so:

- every argument is validated against a fixed character class before it reaches a path or stdout (a `%H` containing a space or newline could otherwise inject a second line);
- an index entry is honoured only if it resolves to a directory inside `host-uuid/`;
- a name registered to one host is never satisfied by another stored host's key — the name-based pin and the key-based lookup cannot be played against each other;
- every failure is silent and exits 0, which leaves ssh exactly where it would be without the helper: verifying against the pin or `known_hosts`.

**Trust statement.** A stored host key is accepted under any name that is not registered to a different host. Holding a provisioned host's private host key therefore lets someone answer as that host under a new name — which is what being that host means. It does not let them answer for a name registered to another host, and it never exposes any key but that host's own.

**Limits.**

- Per-host *options* (`Port`, `ProxyJump`, legacy algorithms) are read when the config is parsed, before the key is known; under a never-provisioned name they do not apply to the first connection. They do from the second, once the name is registered.
- A registered name takes on the host's whole `config`, including a `Port` set for another route to it.
- Two simultaneous connections with the same name, port and user share one `%C` and can race on the links.
- Certificates (`<key>-cert.pub`) are loaded when the config is parsed, before the slots are filled, so certificate authentication through a slot does not work. A certificate the user's own config lists is still used through that config's own lines.
- At most four keys go through the slots; any further keys the user's config lists are still offered by those lines themselves, after the slots.
- An `IdentityFile` path using a token the helper does not expand (anything but `%d %u %r %h %n %p %%` and `~`) is not put in a slot.
- `ForwardAgent yes` to a provisioned host has no agent to forward; name the socket explicitly (`ssh-conf <host> ForwardAgent <path>`).
- `Match final` makes ssh parse its configuration twice, so any `Match exec` in the user's own config runs twice per connection.
- For a name that is not pinned, the helper runs three times per connection (reset, and two calls from ssh during verification) and, for a server that is not in the store, asks `ssh -G` once. Pinned names start no process (see the shortcut above).

### Token semantics

- `%h` — the hostname or alias as typed by the user. The only token the block needs, and one ssh accepts in `Include`.
- `%r` — the remote username, expanded in `IdentityFile` at connect time.

### Why not `%K` (W11)

The original design keyed the lookup on `%K`, the base64 host key, through `Include by-key/%K/trusted.conf`, with `trusted.conf` turning host-key checking *off* on the argument that reaching the path proved the key. Current OpenSSH does not accept `%K` there: ssh_config(5) defines it only for `KnownHostsCommand`. Tested on 10.6p2 (portable, macOS), Apple's 10.3p1 and Ubuntu 26.04's 10.2p1, with the same result on all three: in `Include` it is a fatal parse error (`unknown key %K`) that makes every `ssh` invocation fail, and in `IdentityFile` the same error is raised at connect time. On those clients a fresh install broke ssh outright.

Older clients behaved differently, which is how the design came about. Up to OpenSSH 9.6 `Include` paths got no token expansion at all (it first appears in the 9.9 source), so the `Include by-key/%K/…` line was read as a literal path that never matched and was silently skipped, leaving the `by-host/%h` lines to do the work without any error. The `IdentityFile by-key/%K/…` line, however, was fatal at connect time on those versions too: tested with real OpenSSH 8.9p1 (Ubuntu 22.04) and 9.6p1 (Ubuntu 24.04) clients against a local sshd, every connection through the January 2026 block ended in `unknown key %K`, including for a host that was also present under `by-host/`. On no client tested (8.9, 9.6, 10.2, 10.3, 10.6) did ssh select a key through `by-key/%K`. Installs that worked were running the `%h`-only block written by the November 2025 installer, whose `%K` support check always reported "unsupported".

What *is* keyed on the host key, and always was, is provisioning: `ssh-new` scans the host, derives its UUID from the key, and links every name to the same host directory. That is what keeps one host with several names from colliding. The one place ssh itself exposes the host key to configuration is `KnownHostsCommand` (`%K`), and the connect-time lookup is now built on that (see "Connect-time lookup by host key" above). `install.sh` now asks the ssh on `PATH` to parse the block (`ssh -G`) before touching `~/.ssh/config`, replaces an old block in place (keeping a timestamped backup), and deletes any leftover `trusted.conf`.

The idea behind `%K` — find the host by its key, whatever it is called — is kept, by the supported route: see "Connect-time lookup by host key" above. The `by-key/` index it relied on is now read by `ssh-unique-key-conn`, and its entries are named by a hash of the key instead of the raw base64 (§4).

### Precedence

`config-top.d/*` wins (user overrides); then the host's pin and identity; then the host's own `config`; then `config-bottom.d/*` (defaults). OpenSSH applies the *first* value seen for any setting that isn't list-typed.

---

## 7. Control flow per operation

Every command runs with `set -u` and without `set -e`. Each step that must stop the command checks its own status (`… || err "…"`). `set -e` was dropped because it does not stop on a failure inside an `&&` list (`cat new > config && chmod 600 config`), a condition or a `$(…)`. Those were exactly the places where a failed write went unnoticed. Loops that must report a failure read from a redirect (`while read …; done < <(…)`), not a pipe, so their status reaches the caller. File copies go through a loop that checks each `cp`, not `find -exec … \;`, which returns 0 even when a copy fails. Private directories are made with `mkdir_private` (`mkdir -p` under `umask 077`), so every directory it creates is 700; `mkdir -p -m 700 a/b` gives that mode to `b` only.

The scripts are lint-clean at shellcheck's default severity (`-x`, so sourced files are followed) and at ruff's default rules. No rule is excluded in configuration. A finding that is deliberate is disabled on its own line, with the reason beside it.

### `ssh-new user@host`

```text
 1. Parse args (template, legacy, comment, key-comment, no-connect)
 2. scan_host_keys host: reached the way ssh reaches the name (HostName,
    Port from `ssh -G`). Direct: ssh-keyscan -p <port> <hostname>. Through
    ProxyJump / ProxyCommand: ssh itself connects once per key type and
    ssh-unique-key-conn records the key it is shown (KnownHostsCommand
    `capture`); verification is made to fail, nothing is authenticated
 3. UUID = sha256(best scanned key)
 4. Find the host if it is already stored — by its registered name
    (by-host/), by any scanned key in the index (by-key/), or by the UUID.
    Name and index naming different hosts → ABORT. A found host's stored
    keys must equal the scan, else ABORT pointing at ssh-host-rotate / ssh-del.
    (A re-keyed server can therefore never slip in as a "new" host under a
    name that is already registered.)
 5. Pre-flight, pinned to the scan: probe publickey-auth support
    (BatchMode, never prompts); warn-and-confirm if absent
 6. Existing host: rewrite known_host_keys (same keys; refreshes the
    informational host column). New host: create host-uuid/UUID/ (0700)
 6. Create host-uuid/UUID/<user>/ (0700)
 7. If <user>/identity absent:
       If --template:
          If template is OPK: validate cert; if expired, run `opkssh login`, re-validate
          Symlink identity/.pub/-cert.pub into templates/<name>/
       Else:
          ssh-keygen: ecdsa -b 384 when server-sig-algs lists ecdsa-sha2-nistp384;
          otherwise by host-key types (ed25519 > ecdsa -b 256 > rsa -b 4096)
 8. Emit host-uuid/UUID/config (with template Include if applicable)
 9. If --legacy: append legacy KexAlgorithms/Ciphers stanza
10. If --comment: write the text to host-uuid/UUID/notice.txt; emit the
    constant line  Match !final exec "cat '<host dir>/notice.txt' >&2"
    (--no-comment removes both). No user text in the config file (W2).
11. write_host_pin: generate known_hosts.pin and pinned.conf (§6)
12. Install the key (unless --no-connect or cert-only auth), every
    connection pinned to host-uuid/UUID/known_hosts.pin:
      already installed? — a login offering ONLY the new key (no agent, no
      host-key helper, -i) whose fingerprint ssh reports as accepted
      no → ssh-copy-id -f
    (ssh-copy-id's own check also offers every other key ssh has, so a
    working ordinary key made it skip the install silently; W15.
    Template keys keep ssh-copy-id's own check: they may need a touch.)
    The copy fails or is interrupted → print the command that installs the
    key by hand ("<type> <base64>" only, safe to paste) and stop before the
    name is registered. Running ssh-new again finds the host and the key
    installed, skips the copy and finishes. --no-connect prints the same.
13. Symlink by-host/<host> → host-uuid/UUID
14. index_host_keys: for each stored key, symlink
    by-key/<sha256("<type> <base64>")> → host-uuid/UUID
15. exec ssh user@host with the same UserKnownHostsFile pin   (unless --no-connect)
```

### `ssh user@host` (after provisioning)

```text
1. OpenSSH reads ~/.ssh/config; Include by-host/<host>/pinned.conf resolves
   to this host's pin, identity file and options
2. OpenSSH connects and verifies the server's key against known_hosts.pin
   only (StrictHostKeyChecking yes); any other key aborts the connection
3. Authenticate with the unique per-host key
```

### `ssh-user-rotate <user@host> | --host <host> | --all`

Rotates identity keys to the strongest type the host accepts. Bulk modes are a sequential loop over the single-identity procedure below; one identity's failure does not stop the rest, and the exit status is non-zero if any failed. `--upgrade` restricts the run to identities that would move to a stronger type, `--older-than <days>` to old keys, and `--dry-run` reports the plan without changing anything.

**Strength ladder** (one table, `new_key_rank` in the script), following OpenSSH's own signature-algorithm preference (`myproposal.h`, reordered in December 2026): mldsa44-ed25519 > ecdsa-384 > ed25519 > ecdsa-256 > ecdsa-521 > rsa ≥ 3072 > smaller rsa > dsa. ECDSA is ranked by curve: a P-384 key is a candidate only when the server lists `ecdsa-sha2-nistp384`, and every ECDSA key is generated with an explicit `-b`, since `ssh-keygen`'s default curve changed with that release. A rotation never moves down the ladder on its own; `--type <type>` asks for one exact type, weaker ones included.

**Every local ssh client must load the key** (`local_ssh_clients`, `ssh_has_key_type` in the include). The clients are each `ssh` on `PATH`, plus `/usr/bin/ssh`, which tools that ignore `PATH` run; `SSHUK_SSH_CLIENTS` (colon-separated paths) replaces that list. A candidate type, the current one included, counts only when all of them list it in `ssh -Q key`. A key only some of them can load sets no floor: it is replaced by the strongest type all of them can use, even a weaker one, and `--upgrade` includes it. The rotation logs in with whichever local ssh can load the key in hand (`ssh_for`), so such a key can still be rotated away. This was learned the hard way: on macOS, Homebrew's OpenSSH 10.6 rotated logins to `mldsa44-ed25519`, and Apple's `/usr/bin/ssh` (10.3) could not load those keys, so it fell back to a password prompt. `ssh-doctor` warns about every key some local ssh cannot load. A stronger type passed over for this reason is named in the result (`mldsa44-ed25519 skipped: /usr/bin/ssh cannot load it`), and so by `ssh-new` and `ssh-doctor` (`key_type_why_not`). Apple's OpenSSH 10.5 has the hybrid only as `ssh-mldsa44-ed25519@openssh.com`, an earlier name: neither ssh loads the other's key, and OpenSSH 10.6 servers accept only `ssh-mldsa44-ed25519`, so the two do not count as one type. Template-linked identities (symlinks) and hardware-backed keys are skipped — those belong to `ssh-template-rotate`. `mldsa44-ed25519` is OpenSSH's post-quantum hybrid signature key (ML-DSA-44 and Ed25519; OpenSSH 10.6+). It is a candidate only when the server advertises it in `server-sig-algs` **and** every ssh client on this machine lists it in `ssh -Q key`; a server that advertises it but refuses the key is handled like any other refused candidate (rolled back, next rung). `ssh-mldsa87-p384` (ML-DSA-87 with P-384, added to OpenSSH in December 2026 but not enabled by default) ranks above it for display; rotation does not generate it until OpenSSH enables it.

The same ladder is shown everywhere a key is: `key_info` (bash) and `identity_scan.key_strength` (web UI) give the same ranks — 55 mldsa87-p384, 50 mldsa44-ed25519, 45 ecdsa P-384, 40 ed25519, 30 ecdsa P-256, 28 ecdsa P-521, 20 rsa ≥ 3072, 10 smaller rsa, 0 dsa, −1 hardware/unknown. `ssh-list` marks post-quantum keys, `--upgradable` lists the logins below the top (own keys only), and `--json` carries `rank`. `ssh-doctor` warns about weak keys (rank < 20) and about keys some local ssh client cannot load, and, when every local ssh can use the hybrid, notes how many logins sit below it — information, not a warning, since many servers do not accept it yet. The web UI colours each key by strength. `ssh-new` generates ECDSA P-384 when the server lists it in `server-sig-algs`, otherwise the strongest type its host-key types suggest, and, when `check_key_auth_support` saw `ssh-mldsa44-ed25519` in the server's `server-sig-algs` and every local ssh supports it, moves the new login to it at once through `ssh-user-rotate --upgrade`: the hybrid key must log in before the first key is removed, and if the server refuses it the first key simply stays.

```text
 1. Resolve host → UUID via by-host (basename of the link, validated as a UUID)
 2. Skip template-linked / hardware-backed identities; apply --older-than
 3. Build a private pin file from host-uuid/UUID/known_host_keys. Every
    connection below uses it with StrictHostKeyChecking=yes, HostKeyAlias,
    GlobalKnownHostsFile=/dev/null, BatchMode=yes, ControlPath=none
 4. Probe (unauthenticated): read the host's server-sig-algs. Host-key
    mismatch → ABORT this host. No extension → fall back to host-key types.
    The probe is only a HINT for ordering candidates
 5. Candidates = accepted types every local ssh can load, not weaker than
    the current key (strictly stronger with --upgrade; no floor when some
    local ssh cannot load the current key), strongest first, current type
    last. --type: exactly that type, or refuse
 6. Prove the current key still logs in (else abort; nothing changed)
 7. For each candidate:
      a. ssh-keygen → <user>/identity.next   (durable BEFORE the remote is touched)
      b. Install identity.next.pub on the host, authenticating with the old key
      c. Log in with identity.next. Success requires exit 0, the marker on
         stdout, AND ssh's "Server accepts key" line naming the new key's
         fingerprint — a login that succeeded through any other key
         (e.g. the old one, offered via the user's config) does not count
      d. On failure: remove the candidate from the host, delete it, next rung
 8. Remove the old key from the host, authenticating with the new one. The
    remote step refuses to write a result that lacks the new key
 9. rename identity.next → identity, then identity.next.pub → identity.pub
10. log_event rotate-key
```

**The invariant:** the old key is removed from the host only after a login positively attributed to the new key, and the new private key is on disk before the host ever learns its public half. There is no point at which a crash leaves the host accepting only a key we no longer hold.

**Recovery.** State is the files themselves, so the next run decides without a journal:

- `identity.next` present and it logs in → continue from step 8.
- `identity.next` present, only `identity` logs in → discard it, start over.
- Neither logs in → keep both, report, change nothing.
- `identity.next.pub` alone (crash between the two renames) → finish the rename, but only if it matches the private key now in `identity`.

**Remote commands** are two constants in the script (add a line; remove a line while keeping another), run as `exec sh -c '<constant>'`. Key material is sent on stdin and matched with `grep -F`; nothing is interpolated into a command string. `ssh-copy-id` is not used here: it has no removal counterpart, and it silently skips installation when any offered key already logs in — which during a rotation the old key always does.

**Failure to remove the old key** (step 8) still completes the local swap — the new key works — but is reported as `partial` with the old key's fingerprint and a non-zero exit, because an old key left authorized defeats the purpose of rotating.

### `ssh-host-rotate <host>` — the host's own keys changed

Strict pinning (§6) means a reinstalled or re-keyed server is refused until its new keys are accepted. `ssh-host-rotate` is the only path that replaces stored host keys after provisioning, so it is built around making that an informed, explicit decision.

```text
 1. Validate <host>; it must be a by-host/ link (a provisioned name)
 2. Finish an interrupted earlier change if rehost.journal exists
 3. Refuse while an identity rotation on the host is unfinished
 4. Resolve where ssh connects: HostName and Port from `ssh -G <host>`
    (through ProxyJump / ProxyCommand via scan_host_keys, as in ssh-new)
 5. ssh-keyscan -p <port> <hostname>  →  SCAN; identical to stored → done
 6. Refuse if any scanned key is indexed to ANOTHER provisioned host
 7. Show every key: removed / added / unchanged, with SHA256 fingerprints,
    every name of the host, and the address scanned. --dry-run stops here
 8. Acceptance, one of:
      --expect <fp>  every expected fp is presented by the server, and at
                     least one of them is an ADDED key
      a terminal     the user types the host name
    Neither → refuse. There is no --yes.
 9. Write known_host_keys.next; write rehost.journal "<old> <new>"
10. complete_rehost (idempotent; also run by step 2):
      rename host-uuid/<old> → host-uuid/<new>   (UUID of the new best key, §5)
      known_host_keys.next → known_host_keys
      write_host_pin                              (new pin, same identities)
      repoint every by-host/ link to the host
      drop the host's by-key/ entries; index_host_keys
      drop per-connection links into the old location
      remove rehost.journal
11. log_event rehost (old and new fingerprints)
```

`--accept-added` is the no-prompt path for a server that only GAINED keys (a new algorithm after an upgrade, say). It replaces steps 5 and 8:

```text
 5'. Log in as a user with an identity on the host, on a connection pinned
     to the stored keys (temporary UserKnownHostsFile under HostKeyAlias
     <host>, no KnownHostsCommand, no agent) with UpdateHostKeys=yes.
     ssh adds a key to that file only after the server signed with it
     (hostkeys-prove@openssh.com) and drops stored keys the server no
     longer offers. The file afterwards is SCAN.
     No stored key accepted, or no identity can log in → refuse.
     Any stored key missing from SCAN → refuse (a re-key, not an addition).
 8'. Accepted: every added key is proven by a server already verified
     with the stored keys. log_event rehost-added.
```

There is no unauthenticated scan on this path: the keys come only from the verified session, so a man in the middle cannot add one.

**What it protects.** The identities do not change: the per-user keys move with the directory, so `authorized_keys` on the server (which a reinstall may have kept, or which the user restores) still matches. Every name that pointed at the host keeps pointing at it. A key the store already holds for a different host cannot be moved over, which stops a server from claiming another provisioned host's identity this way.

**What it relies on.** The scan is unauthenticated against the old keys by definition — the old keys are what changed. The defence is the fingerprint check by the user, against a channel the network attacker does not control. `--expect` exists so that check can be scripted without weakening it: a fingerprint the user did not supply is never accepted.

**Limits.** Scanning through `ProxyJump` or `ProxyCommand` needs OpenSSH 8.5 or newer (`KnownHostsCommand`). Per-host options the scan cannot see (e.g. `HostKeyAlias`) are not taken into account.

### `ssh-template-rotate <template>` — a shared template key

A template key is shared by every login linked to it, and each login works only while its server accepts the template's *current* key. Rotation is therefore all or nothing:

```text
1. Refuse OpenPubKey (new sign-in) and hardware-key (new device) templates
2. Find the linked logins: every host-uuid/*/<user>/identity link that
   resolves into templates/<name>/; each needs a host name to connect to
3. Generate new keys in templates/<name>/.next/, copy the old public keys
   to .next/old/, write .next/PHASE = installed
4. On every login: install the new public key (REMOTE_ADD, authenticating
   with the current key), then require a login accepted for the new key's
   fingerprint
5. Any failure → remove the new key again from every server (REMOTE_DEL, with
   the current key), delete .next/: nothing changed anywhere. Stop
6. PHASE = retiring. On every login: remove the old key, keeping the new one
   (REMOTE_REMOVE, with the new key); a failure here is reported with the
   fingerprint left behind, never undone
7. Swap the template's files (private, then public) — every linked login
   switches at once; delete .next/; log_event template-rotate
```

**Recovery.** An interrupted run is recognised by `.next/`. In phase `installed` the old key still works everywhere, so it is rolled back and a fresh rotation starts. In phase `retiring` old keys may already be gone, so it is *finished* — rolling back then could leave a server accepting neither key.

Every connection offers only the one key (`-i`, `IdentitiesOnly`, no agent, no host-key helper) and is pinned to the host's `known_hosts.pin`.

### `ssh-del [user@]host`

```text
1. Validate user and host; resolve the host by its registered name
   (by-host/<host>), no scan. A hand-made entry: delete locally, stop
2. Refuse while an identity rotation for the login is unfinished
3. Show what will happen (key fingerprint, template, whether the host goes
   too); confirm at a terminal, or --yes
4. Unless --keep-remote: log in with exactly this key (IdentitiesOnly, no
   agent, no host-key helper), pinned to known_hosts.pin, and run a constant
   remote script that removes that one authorized_keys line (key on stdin).
   Unreachable or refused: say so with the fingerprint left behind; at a
   terminal ask before deleting locally anyway
5. Delete host-uuid/UUID/<user>/ (a template-linked login: the links only)
6. No other logins on the host: remove every by-host name pointing at it,
   its by-key entries, and the host directory
7. log_event delete-user (whether the server removal happened), delete-host
```

---

## 8. Web UI architecture

The web UI is **stdlib-only Python** (post-refactor) plus **vendored JavaScript** with no runtime dependencies.

### Process model

- One Python process. `python3 lib/ssh-ui.py` — no venv, no `pip install`, no first-run setup.
- HTTP server built on `http.server.ThreadingHTTPServer` (stdlib) with a hand-rolled router.
- WebSocket: a single ~200-LOC RFC 6455 handler we own, wired into the same `ThreadingHTTPServer` via HTTP `Upgrade`. No `socket.io`. No `gevent`/`eventlet`. Plain threads, one per WebSocket connection.
- PTY: `pty.fork()` + `select()` on the master FD, same as today, but the framing layer is ours, not flask_socketio's.
- Binds `127.0.0.1` on a random port. Single-process; no multi-worker model.

### Auth

- One-time auth token (`secrets.token_urlsafe(32)`) generated per process startup.
- First request with `?token=...` validates via `hmac.compare_digest`, sets an HTTP-only `SameSite=Strict` cookie, redirects to a clean URL.
- All subsequent requests authenticated by cookie.
- The dispatcher checks the cookie before routing, for every path but the public assets; no per-handler decorator to forget.
- POST and DELETE, and the WebSocket upgrade, are refused (403) when their `Origin` is not this server's own; GET changes nothing.
- WebSocket upgrade requests carry the same cookie and are validated before `pty.fork()`.

### Rendering

- `index.html` is **static**. The Python process serves it as a static file. No templating engine; no Jinja2.
- All dynamic data flows over JSON endpoints (`/api/identities`, `/api/templates`, `/api/history`). The browser fetches on load and renders client-side.
- This collapses the previous "SSR for dashboard, JSON for everything else" inconsistency into a single SPA pattern.

### Endpoints (post-refactor)

| Route | Method | Purpose |
| ----- | ------ | ------- |
| `/` | GET | Serve static `index.html` |
| `/assets/<path>` | GET | Static asset (CSS, JS, vendored xterm.js) |
| `/api/identities` | GET | List host identities + users (replaces SSR data) |
| `/api/templates` | GET / POST | List / create templates |
| `/api/templates/<name>` | DELETE | Remove template |
| `/api/history` | GET | Read `history.jsonl` (last N) |
| `/api/user/rotate` | POST | Shell out to `ssh-user-rotate <uuid> <user>` |
| `/api/rotate/plan` | GET | Shell out to `ssh-user-rotate --all --upgrade --dry-run --json` |
| `/api/rotate/upgrade` | POST | Shell out to `ssh-user-rotate --all --upgrade --json` |
| `/api/user/delete` | POST | Shell out to `ssh-del --force --json` |
| `/ws` | GET (Upgrade) | WebSocket for PTY-backed flows |
| `/favicon.ico`, `/robots.txt` | GET | Trivial responses |

Every state-mutating endpoint shells out to a `bin/ssh-*` script and reads `--json` output.

`--json` for `ssh-new`, `ssh-conf`, `ssh-host-rotate`, `ssh-template-rotate`, `ssh-backup` and `ssh-restore` comes from one helper in the shared include, `json_wrap`. With `--json`, the command runs again as a child whose stdout is sent to stderr and whose fd 3 is the JSON stream: `json_event` writes one object per event, `json_result` the result, `{"event":"result","ok":...}`. The wrapper passes each line on and guarantees the last one is a result. When the child ends without one (an `err`, an unexpected exit, a signal), the wrapper writes `"ok":false` with the child's last error message, which `err` also sends to fd 4, and `"exit"`. The exit status is the child's. Because of this, no exit path needs its own JSON, and a validator that fails in a `$(...)` still names its error. Python does not call `ssh-keygen`/`ssh-keyscan`/`ssh-copy-id` directly. This eliminates the duplicated command-construction logic (W3) and ensures every mutation passes through `log_event`.

### WebSocket protocol (hand-rolled)

The browser uses the native `WebSocket` API (no `socket.io-client`). Messages are JSON envelopes:

```text
client → server:  {"op": "spawn",  "cmd": "create"|"connect"|"template", "args": {...}}
client → server:  {"op": "input",  "data": "<utf-8 keystrokes>"}
client → server:  {"op": "resize", "cols": <int>, "rows": <int>}

server → client:  {"op": "output", "data": "<utf-8 bytes from PTY>"}
server → client:  {"op": "ended",  "exit_code": <int>}
server → client:  {"op": "error",  "message": "<string>"}
```

Each WebSocket connection owns one PTY. `spawn` is rejected if a PTY is already attached; `input` and `resize` are rejected until one is.

`terminal.parse_message` checks every message in full before anything acts on it. The op decides which fields may appear. A field that is missing, unexpected or of the wrong type refuses the whole message, and so does an unknown op or `cmd`. Spawn `args` per `cmd`: `create` takes `user_host` (required), `template` (`"none"` for none), `key_comment` (empty for none) and `legacy` (true or false); `connect` takes `user` and `host`; `template` takes `action` (`generate-sk`, `generate-opk` or `generate-keys`) and `name`. String values go through the validators below. `input` must be text that encodes as UTF-8; `cols` and `rows` are whole numbers from 1 to 1000. A refused message gets an `error` reply and the session continues. Reconnection of a detached browser window targets a known `term_id` (carried in a query param on the WS URL) — only one reconnect within a 15-second grace window before the PTY is reaped.

### Attack surface inventory

Every place untrusted data enters the system. Every entry goes through `lib/ssh_ui/validators.py` (Python) or its twin `bin/_validators.inc.sh` (bash, loaded by the shared include for every command). The two modules implement the same function set and are tested against one shared list of inputs, `tests/validators/corpus.tsv`.

| # | Input | Validator | Notes |
| --- | ----- | --------- | ----- |
| 1 | `user_host` field | `validate_user_host` | regex `^[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+$` |
| 2 | `template` name | `validate_template_name` | `^[a-zA-Z0-9_-]+$`, max 64 |
| 3 | `key_comment` | `validate_key_comment` | `^[a-zA-Z0-9 ._@-]+$`, max 128 |
| 4 | `comment` text (for `--comment`) | `validate_comment_text` | length-bounded; written to `notice.txt`, never interpolated (W2 fix) |
| 5 | host name (`/api/name/delete`) | `validate_hostname` | `^[a-zA-Z0-9.-]+(:[0-9]+)?$` |
| 6 | *(removed)* | — | The web UI no longer accepts a password: `/api/deploy` was removed in Phase 4. Password-based key setup happens in `ssh-new`, in the UI's terminal, where `ssh-copy-id` prompts directly |
| 7 | `uuid` in API routes | `validate_uuid` | strict `^[a-f0-9]{64}$` (was `os.path.basename` only) |
| 8 | WebSocket messages | `terminal.parse_message`, at handler entry | Exact fields per op and `cmd`, typed; string values through the same validators as the HTTP endpoints; see the protocol above. Limits (`lib/ssh_ui/limits.py`): 30 upgrades per minute, 8 sessions at once, 400 messages per 2 s per session, 64 KiB per frame |
| 9 | Inbound URL `?token=...` | `hmac.compare_digest` | |
| 10 | `ssh-keyscan` output | `awk` + `sort` | Untrusted from a network MITM perspective; pinned on second use |
| 13 | Arguments ssh passes to `ssh-unique-key-conn` (`%K`, `%t`, `%H`, `%n`, `%C`) — the first three come from the remote server or the command line | fixed character class and length per argument, in the helper | Its stdout is trusted by ssh as `known_hosts` lines; anything invalid yields no output and no file (§6) |
| 12 | `ssh -v` output during rotation (`server-sig-algs`, "Server accepts key") | pattern-matched against fixed strings and our own fingerprint | Fail-closed: an unparseable line aborts the rotation with the old key intact; never interpolated |
| 11 | `opkssh` stdout/stderr | not parsed; only side-effect on `identity-cert.pub` is checked via `check_cert_validity` | |

### Static asset supply chain (W5 fix)

All JS/CSS is vendored. The repo holds:

```text
lib/ui/vendor/
├── SHA384SUMS              ← one line per file: "<sha384>  <relpath>"
├── xterm-5.5.0.js
├── xterm-5.5.0.css
└── xterm-addon-fit-0.10.0.js
```

`scripts/check vendor` recomputes SHA-384 over every file in `vendor/` and compares to `SHA384SUMS`. CI runs the same check. Bumping a vendored file requires updating `SHA384SUMS` in the same commit — the diff is visible in code review.

`socket.io-client` is *removed* from the vendor set; xterm.js does not depend on it, and our hand-rolled WebSocket uses the browser's native `WebSocket` API.

`install.sh` no longer performs any network fetch.

---

## 9. Logging

Single stream, `history.jsonl`. Written by bash scripts via `log_event` (which JSON-encodes its arguments) and by the Python web UI through the same shell helpers (i.e. via shelled-out CLI calls — see [§8](#endpoints-post-refactor) note about every mutation passing through bash).

Python `logger` to stderr is kept for WebSocket lifecycle / PTY-spawn debug output only. Operational events do not go there.

---

## 10. Open questions / decisions deferred

- **UUID derivation under partial scans.** Three options on the table; see W1. Decision in `REFACTOR.md` Phase 3.
- **Hardware-key and OpenPubKey templates under the connect-time lookup.** `pinned.conf` now sets `IdentityAgent none` and `IdentitiesOnly yes`, and identities reached through `conn/%C` are read at authentication time. Neither template type has been exercised against that; certificates in particular are loaded at parse time (see the limits in §6).
- **Racing connections on one `%C`.** Acceptable as is, or worth a per-connection lock.
- **Pre-10 clients.** The block is verified against the installed ssh before it is written, but the end-to-end behaviour has only been run on OpenSSH 10.x.
- **Where does `opkssh login` actually deposit the certificate?** The current OPK flow asks the user for the path because we don't know. Pinning this (or wrapping opkssh) would remove a sharp edge.
- **Should the web UI support remote (non-localhost) operation?** No, by current decision. Going remote would require TLS, real auth, CSRF tokens. Out of scope.

---

## 11. Quick reference: file layout map (post-refactor)

```text
ssh-unique-key/
├── ARCHITECTURE.md          ← this document
├── REFACTOR.md              ← phased refactor plan
├── README.md                ← short overview, install, usage
├── LICENSE
├── install.sh               ← installs symlinks into ~/bin, sets up ~/.ssh/config
├── scripts/
│   ├── check                ← local validation entry (lint/syntax/test/vendor)
│   └── install-hooks        ← installs .git/hooks/pre-push → scripts/check
├── bin/                     ← bash CLI
│   ├── _ssh-unique-key.inc.sh   shared sourced helpers
│   ├── _validators.inc.sh       input validation (paired with lib/ssh_ui/validators.py)
│   ├── ssh-new
│   ├── ssh-del
│   ├── ssh-conf
│   ├── ssh-template
│   ├── ssh-host-rotate               accept new host keys for a provisioned host
│   ├── ssh-user-rotate
│   ├── ssh-template-rotate      replace a template's keys on every linked server
│   ├── ssh-backup
│   ├── ssh-restore
│   ├── ssh-history
│   ├── ssh-list                 inventory of hosts, names and logins (read-only)
│   ├── ssh-doctor               health check of client, config block and store (read-only)
│   └── ssh-ui                   exec python3 lib/ssh-ui.py
├── lib/
│   ├── ssh-ui.py            ← entry point: `python3 ssh-ui.py`
│   └── ssh_ui/              ← stdlib-only package
│       ├── __init__.py
│       ├── server.py        ← ThreadingHTTPServer + router
│       ├── auth.py          ← token, cookie, verify_request
│       ├── ws.py            ← RFC 6455 framing + handshake
│       ├── pty_manager.py   ← active terminals, lifecycle, reader loop
│       ├── terminal.py      ← WS PTY session protocol (spawn/input/resize)
│       ├── handlers.py      ← HTTP handler functions per route
│       ├── identity_scan.py ← filesystem walk → JSON
│       ├── validators.py    ← input validation (paired with bin/_validators.inc.sh)
│       └── subprocess_runner.py ← single wrapper around subprocess.run for bin/ssh-*
├── lib/ui/
│   ├── index.html           ← static SPA shell
│   ├── app.js               ← native fetch + native WebSocket
│   ├── style.css
│   └── vendor/
│       ├── SHA384SUMS
│       ├── xterm-<ver>.js
│       ├── xterm-<ver>.css
│       └── xterm-addon-fit-<ver>.js
├── tests/
│   ├── bash/                ← bats suite
│   ├── python/              ← unittest / pytest
│   └── threat/              ← Phase 6 regression suite (per threat A–F)
└── .github/
    └── workflows/
        └── check.yml        ← thin wrapper: runs scripts/check
```

The `lib/requirements-ui.txt` file is **removed** in Phase 1. No pip dependencies.
