#!/usr/bin/env bash
# reconx dependencies — installs the system packages and language toolchains the
# framework and its tools need, on every mainstream Linux distribution.
#
#   ./deps.sh                 system packages only
#   ./deps.sh --tools         ...then every missing recon tool
#   ./deps.sh --attack        ...then the attack-tool catalogue
#   ./deps.sh --all           both tool sets
#   ./deps.sh --list          print the package list for this distribution and exit
#   ./deps.sh --check         report which dependencies are present, install nothing
#   ./deps.sh --user          no sudo: install language tooling into ~/.local
#   ./deps.sh --dry-run       print every command, run nothing
#
# Supported: apt (Debian/Ubuntu/Kali/Mint/Pop!_OS), dnf (Fedora/RHEL/Rocky/Alma),
# pacman (Arch/Manjaro/EndeavourOS), zypper (openSUSE/SLES), apk (Alpine),
# xbps (Void), emerge (Gentoo), eopkg (Solus).
set -uo pipefail

WITH_TOOLS=0
WITH_ATTACK=0
USER_MODE=0
DRY=0
LIST_ONLY=0
CHECK_ONLY=0

for arg in "$@"; do
  case "$arg" in
    --tools|--with-tools) WITH_TOOLS=1 ;;
    --attack) WITH_ATTACK=1 ;;
    --all|--everything) WITH_TOOLS=1; WITH_ATTACK=1 ;;
    --user) USER_MODE=1 ;;
    --list) LIST_ONLY=1 ;;
    --check) CHECK_ONLY=1 ;;
    --dry-run) DRY=1 ;;
    -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) printf 'unknown option: %s (try --help)\n' "$arg" >&2; exit 2 ;;
  esac
done

say()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*"; }
run()  { if [ "$DRY" -eq 1 ]; then printf '   [dry] %s\n' "$*"; else "$@"; fi; }

SUDO=""
if [ "$(id -u)" -ne 0 ] && [ "$USER_MODE" -eq 0 ]; then
  if command -v sudo >/dev/null; then SUDO="sudo"; else warn "not root and no sudo: pass --user"; fi
fi

detect_distro() {
  if   command -v apt-get      >/dev/null; then echo debian
  elif command -v dnf          >/dev/null; then echo fedora
  elif command -v pacman       >/dev/null; then echo arch
  elif command -v zypper       >/dev/null; then echo suse
  elif command -v apk          >/dev/null; then echo alpine
  elif command -v xbps-install >/dev/null; then echo void
  elif command -v emerge       >/dev/null; then echo gentoo
  elif command -v eopkg        >/dev/null; then echo solus
  else echo unknown
  fi
}
DISTRO="$(detect_distro)"

# Package names per family. Correct names matter: Arch ships pipx as python-pipx and
# openSUSE as a versioned pythonNNN-pipx, so the bare name fails on a healthy system.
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

# Optional toolchains, installed only when a tool needs them: Rust for x8/findomain,
# Node for domdig. Missing ones are reported, never fatal.
packages_optional() {
  case "$DISTRO" in
    debian)  echo "cargo nodejs npm" ;;
    fedora)  echo "cargo nodejs npm" ;;
    arch)    echo "rust nodejs npm" ;;
    suse)    echo "cargo nodejs npm" ;;
    alpine)  echo "cargo nodejs npm" ;;
    void)    echo "cargo nodejs npm" ;;
    gentoo)  echo "dev-lang/rust net-libs/nodejs" ;;
    solus)   echo "rust nodejs" ;;
    *)       echo "" ;;
  esac
}

PKGS="$(packages_for)"

if [ "$LIST_ONLY" -eq 1 ]; then
  say "distribution family: ${DISTRO}"
  printf 'dependencies: %s\n' "${PKGS:-(none — install python3, git, curl, jq by hand)}"
  printf 'optional:     %s\n' "$(packages_optional)"
  exit 0
fi

install_one_pkg() {
  local pkg="$1"
  case "$DISTRO" in
    debian) $SUDO apt-get install -y "$pkg" ;;
    fedora) $SUDO dnf install -y "$pkg" ;;
    arch)   $SUDO pacman -S --needed --noconfirm "$pkg" ;;
    suse)   $SUDO zypper --non-interactive install "$pkg" ;;
    alpine) $SUDO apk add --no-cache "$pkg" ;;
    void)   $SUDO xbps-install -Sy "$pkg" ;;
    gentoo) $SUDO emerge --ask=n "$pkg" ;;
    solus)  $SUDO eopkg install -y "$pkg" ;;
    *)      return 1 ;;
  esac
}

install_packages() {
  local pkgs="$1" rc=0
  [ -n "$pkgs" ] || { warn "no package list for '$DISTRO' — install python3, git, curl, jq by hand"; return 0; }
  case "$DISTRO" in
    debian) if [ "$DRY" -eq 1 ]; then run $SUDO apt-get update -qq; run $SUDO apt-get install -y $pkgs
            else $SUDO apt-get update -qq >/dev/null 2>&1 || true; $SUDO apt-get install -y $pkgs || rc=$?; fi ;;
    fedora) run $SUDO dnf install -y $pkgs || rc=$? ;;
    arch)   if [ "$DRY" -eq 1 ]; then run $SUDO pacman -Sy --needed --noconfirm $pkgs
            else
              # -Sy on a live system is a partial upgrade: only sync for an unknown package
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

  # One unavailable name must not abort the install: retry individually and continue.
  if [ "$rc" -ne 0 ] && [ "$DRY" -eq 0 ]; then
    warn "batch install failed (rc=$rc) — retrying package by package"
    local failed=""
    for p in $pkgs; do
      install_one_pkg "$p" >/dev/null 2>&1 || failed="$failed $p"
    done
    [ -n "$failed" ] && warn "not available in your repositories:$failed (continuing without them)"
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
    || { warn "could not bootstrap pipx (pip missing?) — install it with your package manager"; return 1; }
  case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) PATH="$HOME/.local/bin:$PATH"; export PATH ;; esac
  hash -r 2>/dev/null || true
  command -v pipx >/dev/null
}

# ---------------------------------------------------------------- check ---------
have_py311() {
  command -v python3 >/dev/null || return 1
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'
}

check_report() {
  local missing=0
  say "dependency check (${DISTRO})"
  if have_py311; then
    printf '   %-12s %-10s %s\n' python3 "ok" "$(python3 -V 2>&1)"
  else
    printf '   %-12s %-10s %s\n' python3 "MISSING" "needs 3.11+ — $(python3 -V 2>&1 || echo 'not installed')"
    missing=$((missing + 1))
  fi
  local tool
  for tool in git curl jq go cargo node npm pipx nmap dig whois make gcc; do
    if command -v "$tool" >/dev/null; then
      printf '   %-12s %-10s %s\n' "$tool" "ok" "$(command -v "$tool")"
    else
      printf '   %-12s %-10s\n' "$tool" "optional"
    fi
  done
  if command -v go >/dev/null && ! command -v cargo >/dev/null; then
    printf '   note: cargo absent — x8 and findomain will be skipped\n'
  fi
  if ! command -v node >/dev/null; then
    printf '   note: node absent — domdig (browser-driven XSS) will be skipped\n'
  fi
  [ "$missing" -eq 0 ] && say "required dependencies present"
  return "$missing"
}

if [ "$CHECK_ONLY" -eq 1 ]; then
  check_report; exit $?
fi

# ---------------------------------------------------------------- install -------
say "distribution family: ${DISTRO}"
say "installing dependencies"
install_packages "$PKGS"

if [ "$DRY" -eq 0 ]; then
  have_py311 || warn "python3 >= 3.11 is required — install it before running reconx"
fi

# optional toolchains: pull them only when the tool sets were asked for
if [ "$WITH_TOOLS" -eq 1 ] || [ "$WITH_ATTACK" -eq 1 ]; then
  OPT="$(packages_optional)"
  if [ -n "$OPT" ]; then
    say "installing optional toolchains (rust, node) for source-built tools"
    install_packages "$OPT"
  fi
fi

ensure_pipx

for d in "$HOME/.local/bin" "$HOME/go/bin" "$HOME/.cargo/bin"; do
  case ":$PATH:" in *":$d:"*) ;; *) PATH="$d:$PATH"; export PATH ;; esac
done
hash -r 2>/dev/null || true

# ---------------------------------------------------------------- tools ---------
install_tool_set() {
  local label="$1" flag="$2"
  say "installing ${label}"
  if [ "$DRY" -eq 1 ]; then
    printf '   [dry] reconx install %s --yes\n' "$flag"
  elif command -v reconx >/dev/null; then
    reconx install "$flag" --yes || warn "some ${label} could not be installed — reconx doctor lists them"
  else
    warn "reconx is not on PATH yet: install it with ./install.sh, then run reconx install ${flag} --yes"
  fi
}

[ "$WITH_TOOLS"  -eq 1 ] && install_tool_set "recon tools"  "--missing"
[ "$WITH_ATTACK" -eq 1 ] && install_tool_set "attack tools" "--attack"

[ "$DRY" -eq 0 ] && check_report
exit 0
