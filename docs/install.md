# Install

## Install

reconx itself is pure Python (3.11+, standard library only). The tools it drives are
optional — a missing tool is reported, never fatal. One script covers both:

```bash
git clone https://github.com/donuthana/reconx ~/tools/reconx
cd ~/tools/reconx
./install.sh              # dependencies + reconx
```

Two scripts, one job each:

| Script | Does |
|---|---|
| `deps.sh` | system packages and language toolchains (python, git, curl, jq, go, rust, node, pipx, nmap, dig, whois, make, gcc, OpenSSL headers) — with `--tools`, `--attack`, `--all`, `--list`, `--check`, `--user`, `--dry-run` |
| `install.sh` | calls `deps.sh`, then installs `reconx` itself and verifies the result |

Use `deps.sh` on its own when you only want the dependencies (a CI image, a container
base, a machine where reconx is already installed).

`install.sh` detects the distribution, installs what that family actually calls the
packages, and puts `reconx` on your PATH via pipx (falling back to `pip --user`).

**[→ Step-by-step walkthrough (WALKTHROUGH.md)](WALKTHROUGH.md)** — first install, what
the output should look like at each step, and what to do when it differs.
**[→ Full reference (INSTALL.md)](INSTALL.md)** — per-distribution commands, no-sudo
installs, systemd unit, configuration variables, upgrading and troubleshooting.

### How much do you want installed?

| Command | What you get | Rough cost |
|---|---|---|
| `./install.sh` | Python, git, curl, jq, Go, pipx, nmap, dig, whois, make, gcc, OpenSSL headers + `reconx` | ~1 min, ~200 MB |
| `./install.sh --tools` | the above **+ every recon tool** in the registry (subfinder, httpx, nuclei, katana, feroxbuster, dnsx, puredns, gowitness, trufflehog, …) | 5–20 min, 1–2 GB |
| `./install.sh --attack` | the above-level framework **+ the 30 attack-catalogue tools** that have a verified install recipe (dalfox, ghauri, commix, sqlmap, ssrfmap, smugglex, jwt-tool, …) | 5–15 min, ~1 GB |
| `./install.sh --all` | everything: both tool sets and all optional build dependencies | 10–30 min, 2–3 GB |

Other switches: `--user` (no sudo), `--no-deps` (packages already present), `--dry-run`
(print every command, run nothing), `--check` (verify an existing install).

Keeping it current is one command — the framework and every tool it manages:

```bash
reconx update          # or: ./install.sh --update
reconx update --check  # what would change, without changing it
```
Preview any tool plan first with `reconx install --missing --dry-run` or
`reconx install --attack --dry-run`.

### Supported distributions

| Family | Package manager | Notes |
|---|---|---|
| Debian, Ubuntu, Kali, Mint, Pop!_OS | `apt` | also installs `libssl-dev pkg-config` so cargo-built tools compile |
| Fedora, RHEL, Rocky, Alma | `dnf` | `openssl-devel`, `bind-utils` |
| Arch, Manjaro, EndeavourOS | `pacman` | AUR helper used for `massdns` / `httpx-toolkit` when present |
| openSUSE, SLES | `zypper` | `libopenssl-devel`, `bind-utils` |
| Alpine | `apk` | musl: some prebuilt Go binaries from third parties are glibc-only — the registry builds those from source instead |
| Void | `xbps` | `openssl-devel` |
| Gentoo | `emerge` | needs `dev-libs/openssl dev-util/pkgconf` for cargo builds |
| Solus | `eopkg` | |
| anything else | — | the Python part still installs; only the package step is skipped (`--no-deps` to force that) |

No sudo? `./install.sh --user` installs into `~/.local` and prints the PATH line to add.
Prefer no script at all:

```bash
python3 -m pip install --user .            # or: pipx install .
reconx doctor                              # what is now available
reconx install --tool subfinder --tool nuclei --yes   # add tools one at a time
```

Verify afterwards with `./install.sh --check` (prints the resolved path of every core
binary) or `reconx doctor` (phases, governor profile, wordlists, per-tool state).

### Arch specifically

`pacman` packages are used where they exist; anything else goes through
`paru`/`yay` (AUR), then `go install`, `pipx`, `cargo`, or a source build. Two
Arch quirks are handled for you:

- ProjectDiscovery's `httpx` installs as the AUR package **`httpx-toolkit`**
  (plain `httpx` is the Python library).
- `massdns` is AUR-only, so `puredns` gets it via your AUR helper, or builds
  from source if you have no helper. If neither works, phase 2 falls back to
  `dnsx -w`, which needs no external resolver binary.

Wordlists are looked up in `$RECONX_WORDLIST_DIR`, `./wordlists`,
`~/.local/share/reconx/wordlists`, `/usr/share/seclists`, `/usr/share/wordlists/seclists`,
`~/tools/SecLists`, then the small lists bundled in the package — so the Arch
`seclists` package works out of the box.

## Updating

```bash
reconx update            # the framework: git pull --ff-only + reinstall (no tools touched)
reconx update --check    # is a newer release out? changes nothing
reconx update --tools    # the recon tools (go install / cargo / pip per tool)
reconx update --attack   # the attack-catalogue tools
reconx update --tool nuclei          # one tool
reconx selftest          # prove the result actually runs
```

They are deliberately separate. The framework update is a git pull and an editable
install; a tool update hits the network, may need a token, and can change how a scan
behaves — so neither happens as a side effect of the other, and `reconx update` says so
when it finishes. `--dry-run` prints the plan without running it.
