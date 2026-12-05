# Installation guide

reconx runs on any mainstream Linux distribution. The framework itself is pure Python
(3.11+, standard library only) and installs in seconds; the recon and attack tools it
drives are optional and can be added in one command.

- [Requirements](#requirements)
- [Walkthrough for a first install](WALKTHROUGH.md)
- [Quick install](#quick-install)
- [How much to install](#how-much-to-install)
- [Per-distribution instructions](#per-distribution-instructions)
- [Installing without sudo](#installing-without-sudo)
- [Installing without the script](#installing-without-the-script)
- [Adding tools one at a time](#adding-tools-one-at-a-time)
- [Verify the install](#verify-the-install)
- [Configuration](#configuration)
- [Run the dashboard as a service](#run-the-dashboard-as-a-service)
- [Browser extension](#browser-extension)
- [Upgrading](#upgrading)
- [Uninstalling](#uninstalling)
- [Troubleshooting](#troubleshooting)

## Requirements

| | Minimum | Comfortable |
|---|---|---|
| OS | any Linux with Python 3.11 | Debian/Ubuntu, Fedora, Arch |
| Python | 3.11 | 3.12 / 3.13 |
| CPU | 1 core | 2 cores |
| RAM | 2 GB | 8 GB (`normal` governor profile) |
| Disk | 200 MB (framework) | 3 GB with every tool |
| Network | outbound HTTPS for tool downloads and recon requests | |

There is no database, no daemon and no build step. Engagements are files under
`~/.local/share/reconx/engagements/`.

## Quick install

```bash
git clone https://github.com/donuthana/reconx ~/tools/reconx
cd ~/tools/reconx
./install.sh
```

That installs the system packages for your distribution family and puts `reconx` on your
`PATH` (pipx, falling back to `pip --user`). Then:

```bash
reconx doctor     # environment, tools, wordlists, governor profile — one screen
reconx init -d example.com
reconx serve --open
```

## How much to install

`install.sh` takes flags, so you can choose the footprint:

| Command | Adds | Time | Disk |
|---|---|---|---|
| `./install.sh` | Python, git, curl, jq, Go, pipx, nmap, dig, whois, make, gcc, OpenSSL headers, `reconx` | ~1 min | ~200 MB |
| `./install.sh --tools` | every recon tool in the registry: subfinder, httpx, nuclei, katana, gospider, feroxbuster, dnsx, puredns, massdns, gowitness, trufflehog, … | 5–20 min | 1–2 GB |
| `./install.sh --attack` | the attack catalogue (30 tools with a verified install recipe): dalfox, ghauri, sqlmap, commix, sstimap, ssrfmap, lfimap, smugglex, jwt-tool, graphw00f, git-dumper, … | 5–15 min | ~1 GB |
| `./install.sh --all` | both tool sets and every optional build dependency | 10–30 min | 2–3 GB |

Other switches:

| Flag | Effect |
|---|---|
| `--user` | no sudo; installs into `~/.local` |
| `--no-deps` | skip the package-manager step |
| `--dry-run` | print every command, execute nothing |
| `--check` | verify an existing install (prints the resolved path of each core binary) |

### `deps.sh` on its own

```bash
./deps.sh                 # dependencies only
./deps.sh --tools         # dependencies + recon tools
./deps.sh --all           # dependencies + both tool sets + rust/node toolchains
./deps.sh --list          # what it would install on this distribution
./deps.sh --check         # what is present, what is missing
./deps.sh --user          # no sudo
./deps.sh --dry-run       # print, do not run
```

Useful in a Dockerfile or CI image (`RUN ./deps.sh --tools`) where the framework is
installed separately, or before `install.sh` if you want to see what touches the system.

Preview a tool plan before committing to it:

```bash
reconx install --missing --dry-run     # recon tools that are absent
reconx install --attack  --dry-run     # attack catalogue, and anything without a recipe
```

## Per-distribution instructions

`install.sh` runs the equivalent of the commands below. They are listed so you can see
exactly what touches your system, or run them yourself.

### Debian, Ubuntu, Kali, Mint, Pop!_OS

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip git curl jq golang-go pipx \
  nmap dnsutils whois make gcc libssl-dev pkg-config ca-certificates
./install.sh --no-deps
```

### Fedora, RHEL, Rocky, Alma

```bash
sudo dnf install -y python3 python3-pip git curl jq golang pipx nmap bind-utils \
  whois make gcc openssl-devel pkg-config ca-certificates
./install.sh --no-deps
```

On RHEL 9 enable EPEL first for `pipx`/`nmap`: `sudo dnf install -y epel-release`.

### Arch, Manjaro, EndeavourOS

```bash
sudo pacman -Sy --needed python python-pipx git curl jq go nmap bind whois make gcc \
  pkgconf openssl ca-certificates
./install.sh --no-deps
```

Note the package name: Arch ships pipx as **`python-pipx`**, not `pipx` — `pacman -S pipx`
answers `target not found: pipx` on a completely healthy system. openSUSE is similar
(versioned, e.g. `python313-pipx`); if the name is unknown on your release, the installer
bootstraps pipx with `pip` instead.

Two Arch packaging quirks are handled automatically by the tool installer:

- ProjectDiscovery's `httpx` ships as the AUR package **`httpx-toolkit`** — plain `httpx`
  is the Python library.
- `massdns` is AUR-only; `puredns` gets it through `paru`/`yay` if you have one, or builds
  it from source. Without either, phase 2 falls back to `dnsx -w`.

### openSUSE, SLES

```bash
sudo zypper --non-interactive install python3 python3-pip python3-virtualenv git curl \
  jq go python3-pipx nmap bind-utils whois make gcc libopenssl-devel pkg-config ca-certificates
./install.sh --no-deps
```

### Alpine

```bash
sudo apk add --no-cache python3 py3-pip py3-virtualenv git curl jq go pipx nmap \
  bind-tools whois make gcc musl-dev openssl-dev libffi-dev pkgconf ca-certificates
./install.sh --no-deps
```

Alpine is musl-based: some third-party prebuilt Go binaries are glibc-only. When a
download fails to execute, the registry builds that tool from source instead — slower,
but it works.

### Void

```bash
sudo xbps-install -Sy python3 python3-pip git curl jq go pipx nmap bind-utils whois \
  make gcc openssl-devel pkg-config ca-certificates
./install.sh --no-deps
```

### Gentoo

```bash
sudo emerge --ask=n dev-lang/python dev-vcs/git net-misc/curl app-misc/jq dev-lang/go \
  dev-python/pipx net-analyzer/nmap net-dns/bind-tools net-misc/whois sys-devel/make \
  sys-devel/gcc dev-libs/openssl dev-util/pkgconf
./install.sh --no-deps
```

### Anything else

The Python part installs anywhere Python 3.11+ exists:

```bash
python3 -m pip install --user .
```

Skip the package step (`./install.sh --no-deps`) and install `git`, `curl`, `jq`, `go` and
`pipx` the way your distribution prefers. Every tool reconx cannot find is reported by
`reconx doctor` with its fallback, never as a crash.

## Installing without sudo

```bash
./install.sh --user
```

Installs `reconx` into `~/.local/bin` (pipx, or `pip --user --break-system-packages` on
distributions that mark Python as externally managed). Add the PATH line it prints:

```bash
export PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/.cargo/bin:$PATH"
```

Put that in `~/.bashrc` or `~/.zshrc` so new shells inherit it.

## Installing without the script

```bash
python3 -m pip install --user .        # or: pipx install .
reconx doctor
```

If you prefer a virtualenv:

```bash
python3 -m venv ~/.venvs/reconx
~/.venvs/reconx/bin/pip install .
~/.venvs/reconx/bin/reconx doctor
```

## Adding tools one at a time

```bash
reconx install --tool subfinder --tool httpx --tool nuclei --yes
reconx install --missing --yes     # everything still missing
reconx install --attack  --yes     # the attack catalogue
reconx install --tool nuclei-dast --dry-run   # shows why a key has no recipe
```

A tool is marked runnable only when its install recipe and its command-line flags were
both verified; anything else is listed with its upstream URL instead of a guessed
command.

## Verify the install

```bash
./install.sh --check     # resolved path of every core binary
reconx doctor            # phases, tools, wordlists, governor profile
reconx selftest          # invoke every tool once: ok / broken / missing, with reasons
reconx --version
```

`reconx selftest` is the one that catches "installed but broken" — a Python traceback, a
missing shared library or a `ModuleNotFoundError` in a wrapper. `doctor` only checks that
the binary exists; `selftest` runs it.

A healthy first run looks like:

```bash
reconx init -d example.com
reconx run --phases passive   # no traffic to the target beyond public sources
reconx report
```

Phase 1 (passive subdomains) only needs `curl`/`dig`; later phases light up as tools
appear. `reconx doctor` tells you exactly which are missing and what each phase does
without them.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `RECONX_HOME` | `~/.local/share/reconx` | where engagements, artifacts and settings live |
| `RECONX_TOOLS` | `~/tools` | where source-built tools are cloned and built |
| `RECONX_WORDLIST_DIR` | auto-detected | wordlist root; searched before `./wordlists`, `$RECONX_HOME/wordlists`, `/usr/share/seclists` and the bundled lists |
| `RECONX_RESOLVERS` | auto | public resolver file for `puredns`/`massdns` |
| `RECONX_OWNER` | `local` | owner applied to engagements created from the CLI |
| `RECONX_DASHBOARD_TOKEN` | — | operator token for `reconx serve` (scripts, MCP) |
| `RECONX_LLM_PROVIDER` / `RECONX_LLM_KEY` / `RECONX_LLM_BASE` | — | provider for `reconx explain` / `reconx ask` |

Run a single engagement elsewhere without touching the default:

```bash
RECONX_HOME=/srv/reconx reconx run --eng client-a --phases passive
```

## Run the dashboard as a service

```ini
# /etc/systemd/system/reconx-dashboard.service
[Unit]
Description=reconx dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=reconx
Group=reconx
Environment=RECONX_HOME=/var/lib/reconx
Environment=PATH=/home/reconx/.local/bin:/home/reconx/go/bin:/usr/local/bin:/usr/bin:/bin
EnvironmentFile=-/etc/reconx/dashboard.env
ExecStart=/usr/bin/python3 -m reconx.cli serve --port 8787 --host 127.0.0.1
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=read-only

[Install]
WantedBy=multi-user.target
```

```bash
sudo install -d -o reconx -g reconx /var/lib/reconx /etc/reconx
printf 'RECONX_DASHBOARD_TOKEN=%s\n' "$(head -c 32 /dev/urandom | base64 | tr -d '/+=')" \
  | sudo tee /etc/reconx/dashboard.env >/dev/null
sudo chmod 600 /etc/reconx/dashboard.env
sudo systemctl daemon-reload && sudo systemctl enable --now reconx-dashboard
```

Put nginx/Caddy in front for TLS; the dashboard binds to loopback and expects to sit
behind a reverse proxy. A systemd unit does not read your shell profile, so keep the
`PATH=` line — tools installed under `~/.local/bin` or `~/go/bin` are invisible without
it. That single missing line is the cause of most "tool not found" reports.

## Browser extension

The extension is in `extension/` and is packaged with every release
(`reconx-extension-<version>.zip`), and the dashboard serves it at
**Settings → API keys → Get the extension**.

Firefox (temporary add-on):

1. `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…**
2. Pick `extension/manifest.json`.
3. Open the popup, set the server (`http://your-server:8787/reconx`), paste an API key
   created in the dashboard, choose the engagement, press **Test**, then **Start capture**.

Chrome, Edge, Brave:

1. `chrome://extensions` → enable **Developer mode** → **Load unpacked** → `extension/`.
2. Same configuration.

Temporary add-ons disappear when the browser restarts; signed permanent installs require
a Developer Edition/Nightly build (Firefox) or packaging the zip through the Chrome Web
Store.

## Upgrading

One command updates the framework and every tool it manages:

```bash
reconx update                # framework + all installed tools
reconx update --check        # report versions, change nothing
reconx update --tools        # only the recon tools
reconx update --attack       # only the attack catalogue
reconx update --tool subfinder --tool nuclei
reconx update --dry-run      # show every command first
```

Or through the installer, which does the same and re-verifies afterwards:

```bash
cd ~/tools/reconx && ./install.sh --update
```

How each kind of tool is updated:

| Manager | Command |
|---|---|
| Go | `go install <module>@latest` |
| pipx | `pipx upgrade <package>` |
| cargo | `cargo install <crate> --force` |
| git checkout | `git -C <dir> pull --ff-only` then its build steps |
| AUR | `<aur-helper> -S --noconfirm <package>` |

Tools installed by the distribution package manager (`nmap`, `sqlmap`) are deliberately
left alone — `pacman`/`apt` own those, and forcing them creates half-upgrades.

For the framework itself: a git checkout is pulled and reinstalled in place; a wheel or
zip install prints the release page to reinstall from.

```bash
cd ~/tools/reconx && git pull && ./install.sh --no-deps
reconx doctor               # confirms nothing regressed
```

Engagement data is untouched by an upgrade — it lives in `RECONX_HOME`. Check
[CHANGELOG.md](CHANGELOG.md) for anything that needs a migration.

## Uninstalling

```bash
pipx uninstall reconx          # or: python3 -m pip uninstall reconx
rm -rf ~/.local/share/reconx   # engagement data (irreversible)
rm -rf ~/tools                 # ONLY if you installed tools there and want them gone
```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `reconx: command not found` | `~/.local/bin` not on PATH | `export PATH="$HOME/.local/bin:$PATH"`, or open a new shell |
| `python3: version 3.10` | distribution ships an older Python | install 3.11+ (Ubuntu 22.04: deadsnakes PPA; Arch/Fedora current packages are fine) |
| `error: externally-managed-environment` | PEP 668 on Debian/Fedora | use `pipx install .` or `python3 -m pip install --user --break-system-packages .` |
| tool install fails on Arch with `httpx` | name clash with the Python library | the registry uses the AUR package `httpx-toolkit`; install it with your AUR helper |
| `cargo install` fails | missing OpenSSL headers | `sudo apt install libssl-dev pkg-config` (dnf: `openssl-devel`, zypper: `libopenssl-devel`) |
| a downloaded Go binary will not run on Alpine | prebuilt binary is glibc-only | the registry builds it from source; or use a glibc-enabled container |
| `killed (memory cap)` during a run | governor protecting a small box | lower concurrency (`reconx run --profile light`) or raise the cap in Settings |
| dashboard starts but tools are "missing" | systemd unit has no PATH | add `Environment=PATH=…` with `~/.local/bin` and `~/go/bin` |
| engagement "not found" in the dashboard | different `RECONX_HOME` or a different account | check `reconx status`; accounts see only their own projects |
| extension says `HTTP 502` / `NetworkError` | a proxy (Caido/Burp/FoxyProxy) is intercepting | add the server host to the proxy's bypass list, or use the extension's proxy-bypass setting |

Still stuck? `reconx doctor --json` plus the failing command is the fastest thing to
attach to an issue.
