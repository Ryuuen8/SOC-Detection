#!/bin/sh
set -eu

lab_user="${LAB_SSH_USER:-siemtest}"
lab_password="${LAB_SSH_PASSWORD:-}"
newline='
'

case "$lab_user" in
  ''|*[!a-zA-Z0-9_-]*) echo "LAB_SSH_USER must contain only letters, digits, underscore, or hyphen" >&2; exit 2 ;;
esac
if [ -z "$lab_password" ]; then
  echo "Set LAB_SSH_PASSWORD before starting the disposable SSH lab" >&2
  exit 2
fi
case "$lab_password" in
  *:*|*"$newline"*) echo "LAB_SSH_PASSWORD cannot contain a colon or newline" >&2; exit 2 ;;
esac

sed -i "s/^AllowUsers .*/AllowUsers ${lab_user}/" /etc/ssh/sshd_config
if ! id -u "$lab_user" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/sh "$lab_user"
fi
printf '%s:%s\n' "$lab_user" "$lab_password" | chpasswd
ssh-keygen -A
rsyslogd
exec /usr/sbin/sshd -D
