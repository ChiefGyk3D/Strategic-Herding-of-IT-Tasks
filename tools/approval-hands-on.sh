#!/bin/sh
set -eu

# Test seam: only the literal value root simulates uid 0.
if [ "${SHIT_HANDS_ON_TEST_ROOT:-}" = root ] || [ "$(id -u)" = 0 ]; then
    printf '%s\n' 'Refusing to run as root.' >&2
    exit 1
fi
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT HUP INT TERM

printf 'stage2 test\n' > "$work/message"
ssh-keygen -q -t ed25519-sk -N '' -f "$work/touch" >/dev/null 2>&1
ssh-keygen -q -t ed25519-sk -O no-touch-required -N '' -f "$work/no-touch" >/dev/null 2>&1
ssh-keygen -Y sign -f "$work/touch" -n shit-approval "$work/message" >/dev/null 2>&1
touch_facts=$(python3 tools/verify_ssh_approval.py inspect "$work/touch.pub" "$work/message" "$work/message.sig")
mv "$work/message.sig" "$work/touch.sig"
ssh-keygen -Y sign -f "$work/no-touch" -n shit-approval "$work/message" >/dev/null 2>&1
no_touch_facts=$(python3 tools/verify_ssh_approval.py inspect "$work/no-touch.pub" "$work/message" "$work/message.sig")
printf 'touch: %s; no-touch: %s\n' "$touch_facts" "$no_touch_facts"
