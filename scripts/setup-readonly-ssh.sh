#!/usr/bin/env bash
set -euo pipefail

# Run this on a TARGET Linux server you want Attesta to inspect.
# Creates a least-privilege 'attesta' user with read-only inspection commands only.

USERNAME="${1:-attesta}"

if ! id "$USERNAME" &>/dev/null; then
  useradd -m -s /bin/bash "$USERNAME"
  echo "Created user: $USERNAME"
fi

mkdir -p "/home/$USERNAME/.ssh"
chmod 700 "/home/$USERNAME/.ssh"
touch "/home/$USERNAME/.ssh/authorized_keys"
chmod 600 "/home/$USERNAME/.ssh/authorized_keys"
chown -R "$USERNAME:$USERNAME" "/home/$USERNAME/.ssh"

SUDOERS_FILE="/etc/sudoers.d/attesta-readonly"
cat <<EOF > "$SUDOERS_FILE"
$USERNAME ALL=(root) NOPASSWD: /usr/sbin/nginx -T, /usr/bin/dpkg-query *, /bin/systemctl is-active *
EOF
chmod 440 "$SUDOERS_FILE"

echo "Read-only Attesta user '$USERNAME' configured."
echo "Paste your Attesta collector public key into /home/$USERNAME/.ssh/authorized_keys"
