# Manual checklist — identity-key rotation

`tests/bash/test_rotate.sh` covers the engine's logic against an ssh test
double. These steps confirm the same behaviour against a real sshd. Use a
disposable host or VM: rotation rewrites that account's `authorized_keys`.

Setup: provision a test host with `ssh-new user@host`. To get a weak key to
upgrade, replace the identity with an RSA-2048 key and authorize it by hand.

- [ ] `ssh-user-rotate --dry-run user@host` reports `planned … would upgrade`
      and changes nothing locally or in the remote `authorized_keys`.
- [ ] `ssh-user-rotate user@host` ends with `rotated`; `ssh user@host` works;
      the remote `authorized_keys` holds the new key and not the old one, and
      every unrelated line is intact.
- [ ] `ssh-user-rotate --upgrade user@host` on the now-ed25519 key reports
      `skipped … already the strongest type`.
- [ ] Interrupt a run (Ctrl-C) right after "Installing new key on host…";
      rerun and confirm it resumes or rolls back and `ssh user@host` works.
- [ ] Edit `host-uuid/<uuid>/known_host_keys` to a different key; rotation
      fails with `HOST KEY MISMATCH` and nothing changes. Restore the file.
- [ ] A host on a non-default port or behind `ProxyJump` (set in
      `config-top.d` or the host's `config`) rotates successfully.
- [ ] `ssh-user-rotate --all --upgrade --dry-run` lists every identity once.
- [ ] Web UI: "Upgrade weak keys" shows the plan, and after confirming, the
      result modal lists each identity's outcome.
- [ ] Repeat one rotation with Apple's `/usr/bin/ssh` first on `PATH`.
