#!/bin/bash
#
# GLINT.command — double-click to run GLINT.
#
# Serves this folder on localhost and opens it in your browser. A local
# server is unavoidable: opening the files directly (file://) gives the page
# no secure context, so WebCrypto and security keys are switched off by the
# browser and nothing works.
#
# The address is deliberately http://localhost — not 127.0.0.1. A security
# key's credential is bound to the exact origin it was enrolled on, so
# changing the hostname would hide every key you have already enrolled.

set -u
cd "$(dirname "$0")" || exit 1

PORT=8710
MAX_PORT=8720

command -v python3 >/dev/null 2>&1 || {
  echo "GLINT needs python3, which this Mac does not have."
  echo "Install Apple's command line tools with:  xcode-select --install"
  echo
  read -r -p "Press return to close."
  exit 1
}

# Find a free port rather than failing if something already uses this one.
while [ "$PORT" -le "$MAX_PORT" ]; do
  if ! nc -z 127.0.0.1 "$PORT" >/dev/null 2>&1; then break; fi
  PORT=$((PORT + 1))
done

if [ "$PORT" -gt "$MAX_PORT" ]; then
  echo "Ports 8710-8720 are all in use. Close whatever is using them and try again."
  read -r -p "Press return to close."
  exit 1
fi

URL="http://localhost:$PORT/"

# Serve only to this machine.
python3 -m http.server "$PORT" --bind 127.0.0.1 >/dev/null 2>&1 &
SERVER_PID=$!

STOPPED=0
cleanup() {
  [ "$STOPPED" -eq 1 ] && return
  STOPPED=1
  echo
  echo "Stopping GLINT."
  kill "$SERVER_PID" >/dev/null 2>&1
  wait "$SERVER_PID" 2>/dev/null
  exit 0
}
trap cleanup INT TERM HUP EXIT

# Wait for it to actually accept connections before opening the browser.
for _ in $(seq 1 40); do
  if nc -z 127.0.0.1 "$PORT" >/dev/null 2>&1; then break; fi
  sleep 0.1
done

echo "GLINT is running at $URL"
echo
echo "Leave this window open while you use it."
echo "Close it, or press Ctrl-C, to stop."
echo

open "$URL" 2>/dev/null || echo "Open $URL in your browser."

# Hold the window open until the user closes it or the server dies.
wait "$SERVER_PID"
