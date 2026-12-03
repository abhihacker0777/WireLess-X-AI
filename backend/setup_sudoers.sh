#!/usr/bin/env bash
set -euo pipefail

USER_NAME="${SUDO_USER:-${USER:-}}"
if [[ -z "${USER_NAME}" || "${USER_NAME}" == "root" ]] || ! [[ "${USER_NAME}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || ! id -u -- "${USER_NAME}" >/dev/null 2>&1; then
  echo "Run this script via sudo from a valid non-root user account."
  exit 1
fi

SUDOERS_FILE="/etc/sudoers.d/wireless-x-ai"
echo "Configuring least-privilege capabilities for dumpcap & scoped sudo for user: ${USER_NAME}"

DUMPCAP_BIN="$(PATH=/usr/sbin:/sbin:/usr/bin:/bin type -P dumpcap || true)"
if [[ -n "${DUMPCAP_BIN}" && -O "${DUMPCAP_BIN}" ]] && getent group wireshark >/dev/null 2>&1; then
  sudo chown root:wireshark "${DUMPCAP_BIN}"
  sudo chmod 0750 "${DUMPCAP_BIN}"
  sudo setcap cap_net_raw,cap_net_admin=ep "${DUMPCAP_BIN}"
  sudo usermod -aG wireshark "${USER_NAME}"
fi

CMDS=()
for bin in iw hciconfig hcitool btmgmt btmon bluetoothctl l2ping timeout ip nmcli; do
  if p="$(PATH=/usr/sbin:/sbin:/usr/bin:/bin type -P "${bin}" 2>/dev/null)"; then
    p="$(readlink -f -- "${p}")"
    if [[ -x "${p}" && "$(stat -c '%u' "${p}")" == "0" && "${p}" =~ ^/[a-zA-Z0-9._/-]+$ ]]; then
      CMDS+=("${p}")
    fi
  fi
done

if [[ ${#CMDS[@]} -eq 0 ]]; then
  echo "No wireless binaries found on PATH."
  exit 1
fi

CMD_LIST="$(printf ', %s' "${CMDS[@]}")"
CMD_LIST="${CMD_LIST:2}"
TMP_FILE="$(sudo mktemp /etc/sudoers.d/.wireless-x-ai.XXXXXX)"
trap 'sudo rm -f "${TMP_FILE}"' EXIT
printf '%s ALL=(root) NOPASSWD: %s\n' "${USER_NAME}" "${CMD_LIST}" | sudo tee "${TMP_FILE}" >/dev/null
sudo chmod 0440 "${TMP_FILE}"
sudo visudo -cf "${TMP_FILE}"
sudo mv -f "${TMP_FILE}" "${SUDOERS_FILE}"
trap - EXIT
echo "Done. Installed ${SUDOERS_FILE}"
