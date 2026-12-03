#!/usr/bin/env bash
set -euo pipefail

USER_NAME="${SUDO_USER:-$USER}"
if [[ "${USER_NAME}" == "root" ]]; then
  echo "Run this script via sudo from your normal user account (not a root login shell)."
  exit 1
fi

SUDOERS_FILE="/etc/sudoers.d/wireless-x-ai"
echo "Configuring least-privilege capabilities for dumpcap & scoped sudo for user: ${USER_NAME}"

if command -v dumpcap >/dev/null 2>&1; then
  sudo setcap cap_net_raw,cap_net_admin+eip "$(command -v dumpcap)"
fi
if getent group wireshark >/dev/null 2>&1; then
  sudo usermod -aG wireshark "${USER_NAME}"
fi

CMDS=()
for bin in iw hciconfig hcitool btmgmt btmon bluetoothctl l2ping ip nmcli; do
  if p="$(command -v "${bin}" 2>/dev/null)"; then
    CMDS+=("${p}")
  fi
done

if [[ ${#CMDS[@]} -eq 0 ]]; then
  echo "No wireless binaries found on PATH."
  exit 1
fi

CMD_LIST="$(IFS=, ; echo "${CMDS[*]}" | sed 's/,/, /g')"
TMP_FILE="$(mktemp)"
echo "${USER_NAME} ALL=(ALL) NOPASSWD: ${CMD_LIST}" > "${TMP_FILE}"
sudo visudo -cf "${TMP_FILE}"
sudo cp "${TMP_FILE}" "${SUDOERS_FILE}"
sudo chmod 0440 "${SUDOERS_FILE}"
rm -f "${TMP_FILE}"
echo "Done. Installed ${SUDOERS_FILE}"
