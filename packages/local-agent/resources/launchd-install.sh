#!/bin/bash
# Install/uninstall JustFixIt agent as a user-level LaunchAgent.
# Usage:
#   ./launchd-install.sh install    — install and start on login
#   ./launchd-install.sh uninstall  — stop and remove
#   ./launchd-install.sh status     — check if running

set -euo pipefail

LABEL="ai.justfixit.agent"
PLIST_SRC="$(cd "$(dirname "$0")" && pwd)/ai.justfixit.agent.plist.template"
PLIST_DST="$HOME/Library/LaunchAgents/$LABEL.plist"
JUSTFIXIT_HOME="$HOME/.justfixit"

ensure_dirs() {
  mkdir -p "$JUSTFIXIT_HOME/bin"
  mkdir -p "$JUSTFIXIT_HOME/logs"
}

expand_plist() {
  sed "s|\${HOME}|$HOME|g" "$PLIST_SRC" > "$PLIST_DST"
}

install_agent() {
  ensure_dirs

  if [ ! -f "$JUSTFIXIT_HOME/bin/justfixit-agent" ]; then
    echo "Error: justfixit-agent binary not found at $JUSTFIXIT_HOME/bin/justfixit-agent"
    echo "Build the agent first: cd packages/local-agent && cargo build --release -p justfixit-agent"
    exit 1
  fi

  if launchctl list "$LABEL" &>/dev/null; then
    echo "Agent already installed. Reloading..."
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
  fi

  expand_plist
  launchctl bootstrap "gui/$(id -u)" "$PLIST_DST"
  echo "JustFixIt agent installed and started."
  echo "  Logs: $JUSTFIXIT_HOME/logs/agent.log"
  echo "  Plist: $PLIST_DST"
}

uninstall_agent() {
  if launchctl list "$LABEL" &>/dev/null; then
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
    echo "Agent stopped."
  fi

  if [ -f "$PLIST_DST" ]; then
    rm "$PLIST_DST"
    echo "Plist removed."
  fi

  echo "JustFixIt agent uninstalled."
}

status_agent() {
  if launchctl list "$LABEL" &>/dev/null; then
    echo "JustFixIt agent is running."
    launchctl list "$LABEL"
  else
    echo "JustFixIt agent is not running."
  fi
}

case "${1:-help}" in
  install)   install_agent ;;
  uninstall) uninstall_agent ;;
  status)    status_agent ;;
  *)
    echo "Usage: $0 {install|uninstall|status}"
    exit 1
    ;;
esac
