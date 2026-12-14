#!/usr/bin/env bash
# Install or update chimera with ALL dependencies — the full RE + exploit + malware toolkit.
# Idempotent — safe to re-run.
#
# Usage:
#   scripts/setup.sh              # install everything (sudo for apt; asks for a password on a TTY)
#   scripts/setup.sh --update     # git-pull chimera + sibling projects, then reinstall/upgrade all
#   scripts/setup.sh --yes        # non-interactive: never prompt (apt is skipped if sudo needs a password)
#   scripts/setup.sh --check      # dry-run: report what's installed/missing
#   scripts/setup.sh --minimal    # venv + chimera[dev] only, no extras
#   scripts/setup.sh --docker     # Docker mode (build image + postgres)
#
# Steps: 1 venv + chimera[dev]  2 pip tools  3 sibling projects (clone/pull + editable
# install)  4 apt packages  5 npm tools  6 status. Full output goes to .setup.log;
# a failed step is reported at the end instead of aborting the rest.

set -euo pipefail

# Everything lives in main(): bash parses a function whole before running it, so
# `--update` can git-pull a new copy of this very file mid-run safely.
main() {
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

MODE="full"
UPDATE=0
YES=0
# Sibling projects chimera wraps (mantis_audit, centurion_*). Add a name here to
# have setup clone/update/install another TyrusRC sibling.
SIBLINGS=(mantis centurion)
GH="https://github.com/TyrusRC"

for arg in "$@"; do
    case "$arg" in
        --docker)  MODE="docker" ;;
        --minimal) MODE="minimal" ;;
        --check)   MODE="check" ;;
        --update)  UPDATE=1 ;;
        --yes|-y)  YES=1 ;;
        -h|--help)
            sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "Unknown argument: $arg (see --help)" >&2
            exit 2
            ;;
    esac
done

# Never block on a hidden prompt.
export GIT_TERMINAL_PROMPT=0 PIP_NO_INPUT=1 DEBIAN_FRONTEND=noninteractive
LOG="$ROOT/.setup.log"
FAILED=()

check_cmd() { command -v "$1" &>/dev/null; }

VENV_PY="python3"
[ -f "$ROOT/.venv/bin/python3" ] && VENV_PY="$ROOT/.venv/bin/python3"
check_py() { $VENV_PY -c "import $1" &>/dev/null; }

status() {
    if [ "$2" = "1" ]; then
        printf "  ✓ %-25s installed\n" "$1"
    else
        printf "  ✗ %-25s MISSING\n" "$1"
    fi
}

# step "label" cmd...  — run with output to $LOG, show elapsed time, record failure.
step() {
    local label="$1"; shift
    local t0=$SECONDS
    printf "  → %-40s" "$label"
    echo "### $label: $*" >>"$LOG"
    if "$@" >>"$LOG" 2>&1; then
        printf "ok (%ss)\n" $((SECONDS - t0))
    else
        printf "FAILED (%ss) — see %s\n" $((SECONDS - t0)) "$LOG"
        FAILED+=("$label")
    fi
}

# Fast-forward a git checkout; never touches local commits or uncommitted work.
git_update() {
    local dir="$1"
    git -C "$dir" rev-parse --abbrev-ref '@{u}' &>/dev/null || {
        echo "  (no upstream branch in $dir — not pulling)"; return 0; }
    git -C "$dir" pull --ff-only
}

# ── Docker mode ──────────────────────────────────────────────────────
if [[ "$MODE" == "docker" ]]; then
    echo "=== Docker setup ==="
    check_cmd docker || { echo "ERROR: docker not found." >&2; exit 1; }
    docker build -t chimera:latest .
    docker compose up -d postgres
    echo "Done. Full stack: docker compose up"
    exit 0
fi

# ── Dependency status ────────────────────────────────────────────────
print_status() {
    echo "=== Chimera Dependency Status ==="
    echo ""
    echo "── Core RE ──"
    for cmd in r2 jadx gdb upx qemu-aarch64 node npm; do
        check_cmd "$cmd" && status "$cmd" 1 || status "$cmd" 0
    done
    echo ""
    echo "── Exploit ──"
    check_py pwnlib     && status "pwntools"   1 || status "pwntools"   0
    check_cmd ROPgadget && status "ROPgadget"  1 || status "ROPgadget"  0
    check_cmd checksec  && status "checksec"   1 || status "checksec"   0
    check_py ropper     && status "ropper"     1 || status "ropper"     0
    echo ""
    echo "── Malware ──"
    check_py yara                               && status "yara-python" 1 || status "yara-python" 0
    { check_cmd capa  || check_py capa.main; }  && status "flare-capa"  1 || status "flare-capa"  0
    { check_cmd floss || check_py floss; }      && status "flare-floss" 1 || status "flare-floss" 0
    echo ""
    echo "── Dynamic ──"
    check_py frida    && status "frida"     1 || status "frida"     0
    check_py unicorn  && status "unicorn"   1 || status "unicorn"   0
    check_py capstone && status "capstone"  1 || status "capstone"  0
    check_py keystone && status "keystone"  1 || status "keystone"  0
    check_py angr     && status "angr"      1 || status "angr"      0
    echo ""
    echo "── SAST ──"
    check_py mantis    && status "mantis-sast" 1 || status "mantis-sast" 0
    check_cmd opengrep && status "opengrep"    1 || status "opengrep"    0
    echo ""
    echo "── Mobile ──"
    check_py centurion && status "centurion" 1 || status "centurion" 0
    check_cmd apktool  && status "apktool"   1 || status "apktool"   0
    echo ""
    echo "── JS deobf ──"
    check_cmd webcrack && status "webcrack"  1 || status "webcrack"  0
    check_cmd prettier && status "prettier"  1 || status "prettier"  0
    echo ""
}

if [[ "$MODE" == "check" ]]; then
    print_status
    exit 0
fi

: >"$LOG"
echo "Logging full output to $LOG"

# ── Step 0: update chimera itself ────────────────────────────────────
if (( UPDATE )); then
    echo "=== Step 0: Update chimera ==="
    step "git pull chimera" git_update "$ROOT"
fi

# ── Step 1: venv + chimera[dev] ──────────────────────────────────────
echo "=== Step 1: Python environment ==="
UPGRADE=""
(( UPDATE )) && UPGRADE="--upgrade"
if check_cmd uv; then
    [[ -d .venv ]] || step "create venv (uv)" uv venv --python 3.12
    PIP="uv pip install $UPGRADE"
else
    check_cmd python3 || { echo "ERROR: python3 not found." >&2; exit 1; }
    [[ -d .venv ]] || step "create venv" python3 -m venv .venv
    step "upgrade pip" .venv/bin/pip install --upgrade pip
    PIP=".venv/bin/pip install $UPGRADE"
fi
# chimera[dev] is the one step everything else needs — stop if it fails.
step "chimera[dev]" $PIP -e ".[dev]"
[[ " ${FAILED[*]} " == *" chimera[dev] "* ]] && { tail -20 "$LOG"; exit 1; }
VENV_PY="$ROOT/.venv/bin/python3"

if [[ "$MODE" == "minimal" ]]; then
    echo "Done (minimal)."; print_status; exit 0
fi

# ── Step 2: pip tools ────────────────────────────────────────────────
echo "=== Step 2: Python packages ==="
step "exploit (pwntools, ROPgadget, ropper)" $PIP pwntools ROPgadget ropper
step "yara-python" $PIP yara-python
step "malware (capa, floss)" $PIP flare-capa flare-floss
step "dynamic (frida, unicorn, capstone, ks)" $PIP frida-tools unicorn capstone keystone-engine
# Firmware (unblob), OS-level emulation (qiling), generic PE unpacking (unipacker).
# unipacker pulls `unicorn-unipacker`, a unicorn fork sharing the `unicorn` import
# name; reassert the real unicorn>=2.0.1 AFTER it (last write wins) so qiling keeps
# working. Both qiling and unipacker run fine against unicorn 2.x.
step "firmware/emulation/unpack (unblob, qiling, unipacker)" $PIP unblob qiling unipacker
# --force-reinstall --no-deps: the fork and real unicorn share the `unicorn/`
# dir, so pip can report unicorn "already satisfied" while the fork's 1.x files
# are still on disk; force a rewrite of the real files without touching deps.
step "reassert unicorn 2.x (override unipacker's fork)" $PIP --force-reinstall --no-deps 'unicorn>=2.0.1'
echo "  (angr builds native wheels — this one can take several minutes)"
step "angr" $PIP angr

# ── Step 3: sibling projects ─────────────────────────────────────────
echo "=== Step 3: Sibling projects ==="
for sibling in "${SIBLINGS[@]}"; do
    DIR="$ROOT/../$sibling"
    if [[ ! -d "$DIR" ]]; then
        step "clone $sibling" git clone "$GH/$sibling.git" "$DIR"
    elif (( UPDATE )); then
        step "git pull $sibling" git_update "$DIR"
    fi
    # Editable: later `git pull`s apply without reinstall; re-running this step
    # picks up new dependencies.
    [[ -d "$DIR" ]] && step "install $sibling (editable)" $PIP -e "$DIR"
done

# ── Step 4: apt packages ─────────────────────────────────────────────
echo "=== Step 4: System packages ==="
APT_PKGS=(radare2 jadx upx-ucl gdb qemu-user qemu-user-static nodejs npm)
if ! check_cmd apt-get; then
    echo "  apt-get not found — install manually: ${APT_PKGS[*]}"
else
    SUDO=()
    if (( EUID != 0 )); then
        if sudo -n true 2>/dev/null; then
            SUDO=(sudo -n)
        elif (( ! YES )) && [[ -t 0 ]]; then
            sudo -v && SUDO=(sudo -n)   # prompt once, visibly, up front
        fi
    fi
    if (( EUID != 0 )) && (( ${#SUDO[@]} == 0 )); then
        echo "  skipped: sudo needs a password and this run is non-interactive. Run:"
        echo "    sudo apt-get install -y ${APT_PKGS[*]}"
        FAILED+=("apt packages (skipped)")
    else
        # Wait up to 2 min for another apt/dpkg holding the lock instead of failing.
        APT=("${SUDO[@]}" apt-get -o DPkg::Lock::Timeout=120 -y)
        step "apt-get update" "${APT[@]}" update -qq
        # One package per call so a missing one (e.g. jadx on older Debian) can't block the rest.
        for p in "${APT_PKGS[@]}"; do
            step "apt $p" "${APT[@]}" install "$p"
        done
    fi
fi

# ── Step 5: npm tools ────────────────────────────────────────────────
echo "=== Step 5: npm tools ==="
NODE_MIN_MAJOR=18   # webcrack / current prettier need Node >= 18

# On WSL a Windows node/npm under /mnt/ can shadow the Linux one and fail on
# UNC paths or permissions; drop those PATH entries for this step.
PATH="$(printf '%s' "$PATH" | tr ':' '\n' | grep -v '^/mnt/' | paste -sd: -)"
export PATH

node_major() { node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0; }

if ! check_cmd npm || ! check_cmd node; then
    echo "  node/npm not found (Linux build) — skipped"
    FAILED+=("webcrack + prettier (node/npm missing)")
elif (( $(node_major) < NODE_MIN_MAJOR )); then
    echo "  Node $(node -v) is too old (need >= ${NODE_MIN_MAJOR}); the distro package is outdated. Install a newer one, then re-run:"
    echo "    curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash - && sudo apt-get install -y nodejs"
    echo "    (or use nvm: https://github.com/nvm-sh/nvm)"
    FAILED+=("webcrack + prettier (Node < ${NODE_MIN_MAJOR})")
else
    NPM_ARGS=(-g --no-fund --no-audit)
    # A root-owned global prefix would need sudo; use ~/.local instead.
    if [[ ! -w "$(npm prefix -g)" ]]; then
        NPM_ARGS+=(--prefix "$HOME/.local")
        export PATH="$HOME/.local/bin:$PATH"
        echo "  global npm prefix not writable — installing to ~/.local (ensure ~/.local/bin is on PATH)"
    fi
    # npm >= 12 blocks dependency install scripts unless allowed; webcrack needs
    # isolated-vm's native build.
    if npm install --help 2>/dev/null | grep -q -- '--allow-scripts'; then
        NPM_ARGS+=(--allow-scripts=isolated-vm)
    fi
    step "webcrack + prettier" npm install "${NPM_ARGS[@]}" webcrack@latest prettier@latest
fi

# ── Done ─────────────────────────────────────────────────────────────
echo ""
print_status
if (( ${#FAILED[@]} )); then
    echo "Steps that did not complete (details in $LOG):"
    printf "  - %s\n" "${FAILED[@]}"
    echo "Re-run scripts/setup.sh after fixing — it is idempotent."
fi
echo "Activate: source .venv/bin/activate"
echo "Verify:   chimera doctor"
}

main "$@"
