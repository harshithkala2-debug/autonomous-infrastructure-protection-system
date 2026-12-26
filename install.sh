#!/bin/sh
# AIPS installer for macOS and Linux. Read it before you run it: it's short.
#
# What it does:
#   1. finds Python 3.11 or newer (and tells you how to get it if it's missing);
#   2. installs AIPS into its own folder, ~/.aips (nothing else on your computer changes);
#   3. links the `aips` command into ~/.local/bin;
#   4. runs `aips start`, which turns on protection for Claude Code (it asks first).
#
# Uninstall: run `aips stop`, then delete ~/.aips and ~/.local/bin/aips.
set -eu

SOURCE="${AIPS_SOURCE:-https://github.com/harshithkala2-debug/autonomous-infrastructure-protection-system/archive/refs/heads/main.zip}"
AIPS_HOME="$HOME/.aips"
VENV="$AIPS_HOME/venv"
BIN="$HOME/.local/bin"

echo "Installing AIPS..."
PY=""
for c in python3.14 python3.13 python3.12 python3.11 python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
    PY="$c"; break
  fi
done
if [ -z "$PY" ]; then
  echo
  echo "AIPS needs Python 3.11 or newer, and it isn't installed."
  echo "  macOS:         brew install python   (or download it from https://www.python.org/downloads/)"
  echo "  Ubuntu/Debian: sudo apt install python3 python3-venv"
  echo "Then run this installer again."
  exit 1
fi

mkdir -p "$AIPS_HOME" "$BIN"
if [ ! -x "$VENV/bin/python" ]; then
  if ! "$PY" -m venv "$VENV"; then
    echo "Could not create the AIPS folder. On Ubuntu/Debian run: sudo apt install python3-venv"
    exit 1
  fi
fi
"$VENV/bin/python" -m pip install --quiet --disable-pip-version-check --upgrade --force-reinstall "$SOURCE" || {
  echo "Downloading AIPS failed. Check your internet connection and try again."; exit 1; }
ln -sf "$VENV/bin/aips" "$BIN/aips"

echo "AIPS $("$VENV/bin/aips" version) installed."
case ":$PATH:" in
  *":$BIN:"*) ;;
  *) echo "Note: add ~/.local/bin to your PATH so \`aips\` works everywhere:"
     echo "  echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.profile   (then open a new terminal)" ;;
esac
echo
# answer questions from the keyboard even when this script itself was piped in
if (exec </dev/tty) 2>/dev/null; then "$VENV/bin/aips" start </dev/tty || true; else echo "Now run: aips start"; fi
