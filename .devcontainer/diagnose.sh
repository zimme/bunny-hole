#!/usr/bin/env bash
set -u

printf '%s\n' '--- host resources ---'
df -h . || true
free -h || true
printf '%s\n' '--- Compose state ---'
if [ -f .env ]; then
  docker compose ps --all || true
  docker compose logs --no-color --tail=100 development || true
else
  echo 'Compose workspace was not initialized.'
fi
