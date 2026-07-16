# Phase 1 manual smoke checklist

Run `bin/ssh-ui` (system python3, no venv). Perform each item in a browser;
tick when the behaviour matches.

## Auth

- [ ] Opening the printed `?token=` URL redirects to a clean `/` and the app loads.
- [ ] A second browser (or private window) without the token gets `401 Unauthorized`.
- [ ] `/logout` clears the cookie; reloading `/` then returns 401.

## Dashboard

- [ ] Identity table renders all hosts with aliases, users, key badges.
- [ ] Host info (ⓘ) modal shows UUID and known host keys.
- [ ] Copy-public-key button puts the key on the clipboard and shows the toast.

## Terminal flows (xterm over native WebSocket)

- [ ] "+ New Identity" → form → terminal opens and runs `ssh-new` interactively.
- [ ] Connect (▸ button) opens a terminal running `ssh user@host`; typing works;
      window resize resizes the remote TTY.
- [ ] Closing the terminal modal mid-session, then re-opening via Detach popout
      within 15 s re-attaches to the same session (banner shows).
- [ ] Leaving a detached session unattended >15 s reaps it (next attach spawns fresh).
- [ ] When the command exits, the terminal shows the exit and the modal closes.

## Templates

- [ ] Template list renders; create `standard` template generates a key without
      a terminal; `sk`/`opk` open the interactive terminal.
- [ ] Delete template works and refreshes the list.

## Other

- [ ] History view lists recent operations, Refresh works.
- [ ] Rotate user key runs `ssh-user-rotate` and shows output in the result modal.
- [ ] Delete user removes it and refreshes the dashboard.
- [ ] Browser devtools console shows no CSP violations anywhere in the flows above.
