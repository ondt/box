#!/bin/sh
# Executed as PID 1's child inside the sandbox. Blocks until the host side
# reports the network as configured (or failed), then replaces itself with
# the requested command.
# Backstop only: net_setup always writes net-ready or net-failed, even on
# timeout, so this cap just guards against the host side vanishing entirely.
# It is kept above net_setup's own timeouts (a ~2s map wait plus two 10s
# steps, ~22s) so a slow but successful setup is not pre-empted into running
# offline.
i=0
while [ ! -e /run/box/net-ready ] && [ ! -e /run/box/net-failed ] && [ "$i" -lt 500 ]; do
  sleep 0.05
  i=$((i + 1))
done
if [ ! -e /run/box/net-ready ]; then
  echo "box: network setup failed or timed out; continuing without connectivity" >&2
fi
exec "$@"
