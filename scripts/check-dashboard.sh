#!/bin/sh
set -eu
npm ci --prefix tests/dashboard --ignore-scripts --no-audit --no-fund
exec node --test tests/dashboard/*.test.js
