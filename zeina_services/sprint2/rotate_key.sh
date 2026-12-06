#!/usr/bin/env bash
# Credential replacement procedure for the JWT signing key (Zeina Sleiman).
#   bash sprint2/rotate_key.sh start    new key signs tokens; the old key still verifies old tokens
#   bash sprint2/rotate_key.sh finish   the old key is removed; tokens signed with it are rejected
# The keys are written only to .env (not committed) and are never printed.
set -eu
ENV_FILE=${ENV_FILE:-.env}
current=$(grep '^SIRMS_SECRET_KEY=' "$ENV_FILE" | cut -d= -f2-)
case "${1:-}" in
  start)
    new=$(python3 -c "import secrets; print(secrets.token_urlsafe(48))")
    sed -i '/^SIRMS_SECRET_KEY=/d; /^SIRMS_SECRET_KEY_PREVIOUS=/d' "$ENV_FILE"
    printf 'SIRMS_SECRET_KEY=%s\nSIRMS_SECRET_KEY_PREVIOUS=%s\n' "$new" "$current" >> "$ENV_FILE"
    echo "Rotation started: new key written (${#new} chars), old key kept as SIRMS_SECRET_KEY_PREVIOUS." ;;
  finish)
    sed -i 's/^SIRMS_SECRET_KEY_PREVIOUS=.*/SIRMS_SECRET_KEY_PREVIOUS=/' "$ENV_FILE"
    echo "Rotation finished: SIRMS_SECRET_KEY_PREVIOUS cleared." ;;
  *) echo "usage: $0 start|finish"; exit 2 ;;
esac
docker compose up -d 2>&1 | grep -E "Recreated|Started|Running" || true
