#!/usr/bin/env bash
# reconx bootstrap — one script for every mainstream Linux distribution.
#
#   ./install.sh                system dependencies + reconx itself
#   ./install.sh --tools        ...plus every missing recon tool (long, ~1-2 GB)
#   ./install.sh --attack       ...plus the attack-tool catalogue
#   ./install.sh --all          ...plus both tool sets and every optional dependency
#   ./install.sh --user         no sudo: pipx/venv into ~/.local
#   ./install.sh --no-deps      skip the package-manager step (deps already present)
#   ./install.sh --dry-run      print every command, run nothing
#   ./install.sh --check        verify an existing install, install nothing
#   ./install.sh --update       update the framework and every installed tool
#
# Supported package managers: apt (Debian/Ubuntu/Kali/Mint/Pop!_OS), dnf (Fedora/RHEL/
# Rocky/Alma), pacman (Arch/Manjaro/EndeavourOS), zypper (openSUSE/SLES), apk (Alpine),
# xbps (Void), emerge (Gentoo), eopkg (Solus). Anything else still works for the Python
# part — only the system-package step is skipped.
set -euo pipefail

WITH_TOOLS=0
WITH_ATTACK=0
USER_MODE=0
NO_DEPS=0
DRY=0
CHECK_ONLY=0
UPDATE=0

for arg in "$@"; do
  case "$arg" in
    --tools|--with-tools) WITH_TOOLS=1 ;;
    --attack) WITH_ATTACK=1 ;;
    --all|--everything) WITH_TOOLS=1; WITH_ATTACK=1 ;;
    --user) USER_MODE=1 ;;
    --no-deps) NO_DEPS=1 ;;
    --dry-run) DRY=1 ;;
    --check) CHECK_ONLY=1 ;;
    --update) UPDATE=1 ;;
    -h|--help) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) printf 'unknown option: %s (try --help)\n' "$arg" >&2; exit 2 ;;
  esac
done

say()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31mxx\033[0m %s\n' "$*" >&2; exit 1; }
run()  { if [ "$DRY" -eq 1 ]; then printf '   [dry] %s\n' "$*"; else "$@"; fi; }

SUDO=""
if [ "$(id -u)" -ne 0 ] && [ "$USER_MODE" -eq 0 ]; then
  if command -v sudo >/dev/null; then SUDO="sudo"; else warn "not root and no sudo: pass --user"; fi
fi

# ---------------------------------------------------------------- distribution ---
detect_distro() {
  if   command -v apt-get  >/dev/null; then echo debian
  elif command -v dnf      >/dev/null; then echo fedora
  elif command -v pacman   >/dev/null; then echo arch
  elif command -v zypper   >/dev/null; then echo suse
  elif command -v apk      >/dev/null; then echo alpine
  elif command -v xbps-install >/dev/null; then echo void
  elif command -v emerge   >/dev/null; then echo gentoo
  elif command -v eopkg    >/dev/null; then echo solus
  else echo unknown
  fi
}
DISTRO="$(detect_distro)"

# Package names per family. A name that does not exist is not fatal: the installer warns
# and continues, because a partial toolchain still gives you the framework plus phases
# that only need Python.
packages_for() {
  case "$DISTRO" in
    debian)  echo "python3 python3-venv python3-pip git curl jq golang-go pipx nmap dnsutils whois make gcc libssl-dev pkg-config ca-certificates" ;;
    fedora)  echo "python3 python3-pip git curl jq golang pipx nmap bind-utils whois make gcc openssl-devel pkg-config ca-certificates" ;;
    arch)    echo "python python-pipx git curl jq go nmap bind whois make gcc pkgconf openssl ca-certificates" ;;
    suse)    echo "python3 python3-pip python3-virtualenv git curl jq go python3-pipx nmap bind-utils whois make gcc libopenssl-devel pkg-config ca-certificates" ;;
    alpine)  echo "python3 py3-pip py3-virtualenv git curl jq go pipx nmap bind-tools whois make gcc musl-dev openssl-dev libffi-dev pkgconf ca-certificates" ;;
    void)    echo "python3 python3-pip git curl jq go pipx nmap bind-utils whois make gcc openssl-devel pkg-config ca-certificates" ;;
    gentoo)  echo "dev-lang/python dev-vcs/git net-misc/curl app-misc/jq dev-lang/go dev-python/pipx net-analyzer/nmap net-dns/bind-tools net-misc/whois sys-devel/make sys-devel/gcc dev-libs/openssl dev-util/pkgconf" ;;
    solus)   echo "python3 python3-pip git curl jq golang pipx nmap bind-utils whois make gcc openssl-devel pkg-config" ;;
    *)       echo "" ;;
  esac
}

install_one_pkg() {
  local pkg="$1"
  case "$DISTRO" in
    debian) run $SUDO apt-get install -y "$pkg" ;;
    fedora) run $SUDO dnf install -y "$pkg" ;;
    arch)   run $SUDO pacman -S --needed --noconfirm "$pkg" ;;
    suse)   run $SUDO zypper --non-interactive install "$pkg" ;;
    alpine) run $SUDO apk add --no-cache "$pkg" ;;
    void)   run $SUDO xbps-install -Sy "$pkg" ;;
    gentoo) run $SUDO emerge --ask=n "$pkg" ;;
    solus)  run $SUDO eopkg install -y "$pkg" ;;
    *)      return 1 ;;
  esac
}

install_packages() {
  local pkgs="$1"
  [ -n "$pkgs" ] || { warn "no package list for '$DISTRO' — install python3, git, curl, jq by hand"; return 0; }

  # One missing package name must never abort the install (seen in the field: Arch
  # answered "target not found: pipx" and took the whole script down with it, leaving
  # nothing installed). Batch first, then retry individually and keep going.
  local rc=0
  case "$DISTRO" in
    debian) if [ "$DRY" -eq 1 ]; then run $SUDO apt-get update -qq; run $SUDO apt-get install -y $pkgs
            else $SUDO apt-get update -qq >/dev/null 2>&1 || true; $SUDO apt-get install -y $pkgs || rc=$?; fi ;;
    fedora) run $SUDO dnf install -y $pkgs || rc=$? ;;
    arch)   if [ "$DRY" -eq 1 ]; then run $SUDO pacman -Sy --needed --noconfirm $pkgs
            else
              # `-Sy` on an existing system is a partial upgrade; only sync when the
              # package is genuinely unknown to the local database.
              $SUDO pacman -S --needed --noconfirm $pkgs >/dev/null 2>&1 \
                || $SUDO pacman -Sy --needed --noconfirm $pkgs || rc=$?
            fi ;;
    suse)   run $SUDO zypper --non-interactive install $pkgs || rc=$? ;;
    alpine) run $SUDO apk add --no-cache $pkgs || rc=$? ;;
    void)   run $SUDO xbps-install -Sy $pkgs || rc=$? ;;
    gentoo) run $SUDO emerge --ask=n $pkgs || rc=$? ;;
    solus)  run $SUDO eopkg install -y $pkgs || rc=$? ;;
    *)      warn "unsupported package manager — skipping system packages"; return 0 ;;
  esac

  if [ "$rc" -ne 0 ] && [ "$DRY" -eq 0 ]; then
    warn "batch install failed (rc=$rc) — retrying package by package so one bad name cannot sink the rest"
    local failed=""
    for p in $pkgs; do
      install_one_pkg "$p" >/dev/null 2>&1 || failed="$failed $p"
    done
    [ -n "$failed" ] && warn "not available in your repositories:$failed"
    warn "continuing — reconx installs without them, and phases degrade gracefully"
  fi
  return 0
}

ensure_pipx() {
  command -v pipx >/dev/null && return 0
  say "pipx is missing — bootstrapping it with pip"
  if [ "$DRY" -eq 1 ]; then
    printf '   [dry] python3 -m pip install --user --break-system-packages pipx\n'
    return 0
  fi
  python3 -m pip install --user --break-system-packages pipx >/dev/null 2>&1 \
    || python3 -m pip install --user pipx >/dev/null 2>&1 \
    || { warn "could not bootstrap pipx — reconx will be installed with pip --user instead"; return 1; }
  for d in "$HOME/.local/bin"; do
    case ":$PATH:" in *":$d:"*) ;; *) PATH="$d:$PATH"; export PATH ;; esac
  done
  hash -r 2>/dev/null || true
  command -v pipx >/dev/null
}

# ---------------------------------------------------------------- verification ---
py_ok() {
  command -v python3 >/dev/null || return 1
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'
}

check_report() {
  local missing=0
  say "verification"
  if command -v reconx >/dev/null; then
    printf '   reconx      %s\n' "$(reconx --version 2>/dev/null | awk '{print $2}')"
  else
    printf '   reconx      MISSING (add ~/.local/bin to PATH)\n'; missing=1
  fi
  for tool in python3 git curl jq go pipx nmap dig whois; do
    if command -v "$tool" >/dev/null; then
      printf '   %-11s %s\n' "$tool" "$(command -v "$tool")"
    else
      printf '   %-11s MISSING\n' "$tool"
    fi
  done
  return $missing
}

if [ "${UPDATE:-0}" -eq 1 ]; then
  say "updating the framework and installed tools"
  if [ "$DRY" -eq 1 ]; then
    printf '   [dry] reconx update --yes --tools --attack\n'
  elif command -v reconx >/dev/null; then
    reconx update --yes --tools && reconx update --yes --attack \
      || warn "some updates failed — rerun with --tools to see the plan"
  else
    warn "reconx is not on PATH — run ./install.sh first"
  fi
  [ "$DRY" -eq 0 ] && check_report || true
  exit 0
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
  say "checking an existing install"
  check_report && say "all core components present" || warn "some components are missing"
  exit 0
fi

say "detected distribution family: ${DISTRO}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ---------------------------------------------------------------- system deps ---
if [ "$NO_DEPS" -eq 0 ]; then
  if [ -x "$HERE/deps.sh" ]; then
    # deps.sh is the single source of truth for package names; keeping one table stops
    # install.sh and deps.sh from drifting (the `pipx` vs `python-pipx` trap).
    say "installing dependencies via deps.sh"
    deps_args=()
    [ "$DRY" -eq 1 ] && deps_args+=(--dry-run)
    [ "$USER_MODE" -eq 1 ] && deps_args+=(--user)
    "$HERE/deps.sh" "${deps_args[@]}" || warn "deps.sh reported a problem — continuing"
  else
    say "installing system packages (skip with --no-deps)"
    install_packages "$(packages_for)"
  fi
else
  say "skipping system packages (--no-deps)"
fi

if [ "$DRY" -eq 0 ]; then
  py_ok || die "python3 >= 3.11 is required (found: $(python3 -V 2>/dev/null || echo none))"
fi

# ---------------------------------------------------------------- reconx itself --
say "installing reconx from ${HERE}"
if [ "$DRY" -eq 1 ]; then
  printf '   [dry] pipx install --force %s   (or: python3 -m pip install --user %s)\n' "$HERE" "$HERE"
elif ensure_pipx; then
  run pipx install --force "$HERE" || run pipx reinstall reconx
else
  run python3 -m pip install --user --break-system-packages -e "$HERE" \
    || run python3 -m pip install --user -e "$HERE"
fi

# PATH for pipx/go/cargo installs — a fresh desktop session on several distros misses these
for d in "$HOME/.local/bin" "$HOME/go/bin" "$HOME/.cargo/bin"; do
  case ":$PATH:" in *":$d:"*) ;; *) PATH="$d:$PATH"; export PATH ;; esac
done
hash -r 2>/dev/null || true

if [ "$DRY" -eq 0 ] && ! command -v reconx >/dev/null; then
  warn "reconx not on PATH yet — open a new shell or export PATH=\"\$HOME/.local/bin:\$PATH\""
fi

# ---------------------------------------------------------------- tool sets -----
install_one_set() {
  local label="$1" flag="$2"
  say "installing ${label} (the long step: clones, package builds, cargo/go installs)"
  if [ "$DRY" -eq 1 ]; then
    printf '   [dry] reconx install %s --yes\n' "$flag"
  elif command -v reconx >/dev/null; then
    reconx install "$flag" --yes || warn "some ${label} could not be installed — reconx doctor lists them"
  else
    warn "reconx is not on PATH; re-run this script once PATH is fixed"
  fi
}

[ "$WITH_TOOLS"  -eq 1 ] && install_one_set "recon tools"  "--missing"
[ "$WITH_ATTACK" -eq 1 ] && install_one_set "attack tools" "--attack"

# ---------------------------------------------------------------- summary -------
if [ "$DRY" -eq 0 ]; then check_report || true; fi

say "next:"
printf '   reconx doctor                 # what is installed, what each phase can do\n'
printf '   reconx init -d example.com    # scope = example.com + *.example.com\n'
printf '   reconx serve --open           # dashboard on 127.0.0.1:8787\n'
printf '\nWordlists: set RECONX_WORDLIST_DIR if they live somewhere unusual.\n'
printf 'Tools:     set RECONX_TOOLS (default ~/tools) for source-built ones.\n'
