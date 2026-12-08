#!/bin/sh
set -eu
PATH=/usr/bin:/bin
export PATH
unset LD_PRELOAD LD_LIBRARY_PATH PYTHONPATH PYTHONSTARTUP PYTHONHOME BASH_ENV ENV
LC_ALL=C
export LC_ALL

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd -P)
for target in "$SCRIPT_DIR" "$SCRIPT_DIR/$(basename "$0")"; do
    mode=$(/usr/bin/stat -c %a -- "$target") || exit 1
    if [ "$((0$mode & 0022))" -ne 0 ]; then
        printf '%s\n' 'Refusing group or world writable script or directory.' >&2
        exit 1
    fi
done

ID=/usr/bin/id
MKTEMP=/usr/bin/mktemp
RM=/usr/bin/rm
MV=/usr/bin/mv
PY=/usr/bin/python3
SSH_KEYGEN=/usr/bin/ssh-keygen
for tool in "$ID" "$MKTEMP" "$RM" "$MV" "$PY" "$SSH_KEYGEN"; do
    case $tool in /*) ;; *) printf '%s\n' 'Tool path must be absolute.' >&2; exit 1;; esac
    if [ ! -f "$tool" ] || [ ! -x "$tool" ]; then
        printf '%s\n' 'Required tool unavailable.' >&2
        exit 1
    fi
done

if [ "$("$ID" -u)" = 0 ]; then
    printf '%s\n' 'Refusing to run as root.' >&2
    exit 1
fi
umask 077
work=$("$MKTEMP" -d)
trap '"$RM" -rf -- "$work"' EXIT HUP INT TERM

printf '%s\n' 'Output is NOT physical-key evidence unless the printed key type starts with sk-.'
printf 'stage2 test\n' > "$work/message"
"$SSH_KEYGEN" -q -t ed25519-sk -N '' -f "$work/touch" >/dev/null 2>&1
"$SSH_KEYGEN" -q -t ed25519-sk -O no-touch-required -N '' -f "$work/no-touch" >/dev/null 2>&1
"$SSH_KEYGEN" -Y sign -f "$work/touch" -n shit-approval "$work/message" >/dev/null 2>&1
touch_facts=$("$PY" "$SCRIPT_DIR/verify_ssh_approval.py" inspect "$work/touch.pub" "$work/message" "$work/message.sig")
"$MV" "$work/message.sig" "$work/touch.sig"
"$SSH_KEYGEN" -Y sign -f "$work/no-touch" -n shit-approval "$work/message" >/dev/null 2>&1
no_touch_facts=$("$PY" "$SCRIPT_DIR/verify_ssh_approval.py" inspect "$work/no-touch.pub" "$work/message" "$work/message.sig")
printf 'touch: %s; no-touch: %s\n' "$touch_facts" "$no_touch_facts"
