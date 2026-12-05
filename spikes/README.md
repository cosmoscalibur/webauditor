# Spikes

Throwaway programs behind `docs/SPIKE-BROWSER.md`. Not part of the workspace (`exclude = ["spikes"]`).

- `fixtures/server.py`: local HTTP fixture (statuses, redirects, CSP, a resource page).
- `rustenium/`: Chromium over CDP (`spike-rustenium`, `chrome_links`), Firefox over BiDi (`firefox`), failure mode (`badpath`).
- `oxide/`: browser_oxide examples (`links`, `page`, `ext`). Run `./setup.sh` first: it vendors the crate and applies `patches/extra-ca.patch` (reads a PEM bundle from `BROWSER_OXIDE_EXTRA_CA`). The vendored copy is git-ignored.

Browser paths are constants at the top of each file.
