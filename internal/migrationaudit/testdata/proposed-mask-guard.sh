echo "Repair unescaped multiline secret corruption in GNOME Keyring"

service="gnome-keyring-daemon.service"
socket="gnome-keyring-daemon.socket"

if systemctl --user show-environment >/dev/null 2>&1; then
  service_was_active=0
  if systemctl --user is-active --quiet "$service" 2>/dev/null; then
    service_was_active=1
  fi

  socket_was_active=0
  if systemctl --user is-active --quiet "$socket" 2>/dev/null; then
    socket_was_active=1
  fi

  masked_units=()

  cleanup() {
    for unit in "${masked_units[@]}"; do
      systemctl --user unmask --runtime "$unit" >/dev/null 2>&1 || true
      rm -f "${XDG_RUNTIME_DIR:-/run/user/$UID}/systemd/user/$unit" 2>/dev/null || true
    done

    systemctl --user daemon-reload >/dev/null 2>&1 || true

    if (( socket_was_active == 1 )); then
      systemctl --user start "$socket" >/dev/null 2>&1 || true
    fi
    if (( service_was_active == 1 )); then
      systemctl --user start "$service" >/dev/null 2>&1 || true
    fi
  }

  trap 'exit 1' INT TERM
  trap cleanup EXIT

  for unit in "$service" "$socket"; do
    unit_state=$(systemctl --user is-enabled "$unit" 2>/dev/null || true)
    if [[ $unit_state != "masked" ]]; then
      if ! systemctl --user mask --runtime "$unit" >/dev/null 2>&1; then
        echo "Failed to mask $unit before keyring repair" >&2
        exit 1
      fi
      masked_units+=("$unit")
    fi
  done

  if ! systemctl --user stop "$service" "$socket"; then
    echo "Failed to stop $service or $socket before keyring repair" >&2
    exit 1
  fi
fi

if command -v omarchy-keyring-repair >/dev/null 2>&1; then
  omarchy-keyring-repair
elif [[ -x $OMARCHY_PATH/bin/omarchy-keyring-repair ]]; then
  "$OMARCHY_PATH/bin/omarchy-keyring-repair"
else
  echo "Cannot repair keyrings: omarchy-keyring-repair is unavailable" >&2
  exit 1
fi

if systemctl --user is-active --quiet dbus-broker.service 2>/dev/null; then
  systemctl --user reload dbus-broker.service >/dev/null 2>&1 || true
fi
