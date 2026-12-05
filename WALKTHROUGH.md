# Step-by-step install walkthrough

A guided install from an empty terminal to a working dashboard, with the expected output
at every step and what to do when something differs. Ten minutes, most of it waiting on
your package manager.

Tested on Arch, Debian/Ubuntu, Fedora, openSUSE, Alpine, Void, Gentoo and Solus. If your
distribution is not in that list, jump to [step 3](#step-3-run-the-installer) — the
Python part works everywhere, only the package step is skipped.

> Run these as your **normal user**, not root. The installer asks for sudo itself when it
> needs it.

---

## Step 0 — Check you have Python 3.11+

```bash
python3 --version
```

**Expect:** `Python 3.11.x` or newer.

- `command not found` → install it (Arch: `sudo pacman -S python`; Debian/Ubuntu:
  `sudo apt install python3`; Fedora: `sudo dnf install python3`).
- `3.10` or older → the framework will not run. Debian 12/Kali 2024 ship 3.11+, Ubuntu
  22.04 needs the deadsnakes PPA, Fedora 38+ and Arch are fine.

## Step 1 — Install git

```bash
git --version
```

**Expect:** `git version 2.4x`. If missing:

```bash
sudo pacman -S git        # Arch
sudo apt install git      # Debian/Ubuntu
sudo dnf install git      # Fedora
```

## Step 2 — Get the code

```bash
mkdir -p ~/tools
git clone https://github.com/donuthana/reconx ~/tools/reconx
cd ~/tools/reconx
ls
```

**Expect:** `README.md  INSTALL.md  install.sh  reconx  tests  pyproject.toml  extension`

You are now in the **repository root**. Every command below runs from here — if you ever
end up inside `reconx/` (the Python package, full of `.py` files), you have gone one level
too deep:

```bash
cd ..        # back to the repository root
```

## Step 3: Run the installer

```bash
./install.sh
```

This installs your distribution's packages, then puts `reconx` on your PATH.

`install.sh` calls `deps.sh` (the dependency half) and then installs the framework. If you
only want the dependencies — a container image, a CI runner, a box where reconx is already
present — run `./deps.sh` alone; `./deps.sh --check` tells you what is missing without
touching anything.

**Expect, on Arch:**

```
==> detected distribution family: arch
==> installing system packages (skip with --no-deps)
:: Synchronizing package databases...
warning: python-3.14.10-1 is up to date -- skipping
...
==> installing reconx from /home/you/tools/reconx
   installed package reconx 0.17.2, installed using Python 3.14.10
   These apps are now available:
    - reconx
==> verification
   reconx      0.17.2
   python3     /usr/bin/python3
   pipx        /usr/bin/pipx
   ...
==> all core components present
```

Warnings like `is up to date -- skipping` are normal. This one is **not** a failure:

```
error: target not found: pipx
!! batch install failed (rc=1) — retrying package by package ...
!! not available in your repositories: pipx
!! continuing — reconx installs without them
```

Arch packages pipx as **`python-pipx`** (openSUSE uses a versioned name such as
`python313-pipx`). The installer retries each package on its own, bootstraps pipx with
`pip` when the repository has no such package, and carries on — as long as you reach
`==> all core components present`, you are done. To install it from the repository:

```bash
sudo pacman -Syu && sudo pacman -S python-pipx     # Arch
```

## Step 4 — Make `reconx` reachable in new shells

The installer prints a PATH line if `~/.local/bin` is not already on your PATH. Add it
once, to your shell profile:

```bash
echo 'export PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/.cargo/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc
```

(zsh: use `~/.zshrc`.) If `reconx` already answers in step 5, skip this.

## Step 5 — Verify

```bash
reconx --version
reconx doctor        # what is installed and what each phase can do
reconx selftest      # does each tool actually run? (ok / broken / missing)
```

**Expect:** `reconx 0.17.2`, then a doctor screen listing phases, the governor profile
chosen for your hardware, wordlist resolution and each tool's state.

`reconx: command not found` despite step 3 succeeding → the PATH line from step 4 is
missing, or you are in a shell that predates it (`exec $SHELL`).

Every tool listed as missing has a fallback, so this is not an error state — it tells you
what each phase will do until you install that tool.

## Step 6 — Create your first engagement

```bash
reconx init -d example.com
```

**Expect:** `scope  : example.com, *.example.com` — the apex and its wildcard, plus a
slug such as `example-com`.

This creates the project folder under `~/.local/share/reconx/engagements/` and is the only
thing that decides what reconx is allowed to touch. Confirm with:

```bash
reconx scope
```

## Step 7 — Run passive recon

```bash
reconx run --phases passive
```

Phase 1 collects subdomains from public sources (crt.sh, certificate transparency,
passive APIs). Nothing is sent to the target itself — this is safe to run before you have
permission to probe, and it is what "passive" means here.

**Expect:** per-tool lines ending in `+N new`, then a summary with artifact counts.

Follow with the in-scope probing profile when you are ready to talk to the target:

```bash
reconx run                 # phases 1-13, passive + in-scope HTTP
reconx run --phases 2,5    # specific phases
reconx run --dry-run       # show the commands without running them
```

Active phases (2, 6, 9, 11, 12, 14) ask for confirmation, or run immediately with
`--active --yes`. Those send real traffic to the target.

## Step 8 — Open the dashboard

```bash
reconx serve --open
```

**Expect:** `reconx dashboard → http://127.0.0.1:8787/` and a browser tab. On first visit
you register the local admin account (username, password of 10+ characters).

What you get:

- **Workflow** — the phase rounds, decision points and attack-tool cards, each tool with
  its own Run button; the header shows which tool is running.
- **Capture** — everything the browser extension sends, per host.
- **Artifacts / Overview / Tips / Settings** — the raw files, counts, finding classes, and
  rate limits + API keys.

Stop it with `Ctrl+C`. To keep it running, see the systemd unit in
[INSTALL.md](INSTALL.md#run-the-dashboard-as-a-service).

## Step 9 — Add tools (optional)

Start small and add what your workflow needs:

```bash
reconx install --tool subfinder --tool httpx --tool nuclei --yes
reconx install --missing --yes      # everything still missing (5-20 min)
reconx install --attack  --yes      # the attack catalogue
```

Or let the installer do the same in one shot:

```bash
./install.sh --all
```

## Step 10 — Keep it current

```bash
reconx update --check     # what would change
reconx update             # framework + every installed tool
```

## Step 11 — Browser extension (optional)

1. Dashboard → **Settings → API keys** → name it `browser` → **Copy** (use the button; the
   visible text is masked and copying it by hand pastes bullets).
2. Firefox: `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…** → pick
   `extension/manifest.json`. Chrome/Edge: `chrome://extensions` → Developer mode →
   **Load unpacked** → the `extension/` folder.
3. In the popup: server `http://127.0.0.1:8787` (or your server), paste the key, set the
   engagement slug, **Save**, **Test**, **Start capture**.

`Test` must report `ok · … · <version>`. Anything else names the layer that failed.

---
## When something goes wrong

| What you see | What it means | Do this |
|---|---|---|
| `error: target not found: pipx` (Arch) | Arch names the package `python-pipx` | `sudo pacman -Syu && sudo pacman -S python-pipx`, or ignore it — the installer already bootstrapped pipx |
| `reconx: command not found` | `~/.local/bin` not on PATH | step 4, then `exec $SHELL` |
| `error: externally-managed-environment` | Debian/Fedora PEP 668 | `pipx install .` (the installer does this automatically) |
| `python3: 3.10` | distribution Python too old | install 3.11+ (Ubuntu 22.04: deadsnakes PPA) |
| `SyntaxError` while running from inside `reconx/` | you are one level too deep | `cd ..` (repository root) |
| `killed (memory cap)` during a run | the governor protecting a small box | `reconx run --profile light` |
| dashboard shows tools as missing | systemd unit started without PATH | add `Environment=PATH=…` (see INSTALL.md) |
| extension says `HTTP 502` | a proxy (Caido/Burp/FoxyProxy) is in front of the browser | add your server host to the proxy's bypass list |

Still stuck: `reconx doctor --json` plus the exact command you ran is the fastest thing to
attach to an [issue](https://github.com/donuthana/reconx/issues).
