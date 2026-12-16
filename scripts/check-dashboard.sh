#!/bin/sh
set -eu
npm ci --prefix tests/dashboard --ignore-scripts --no-audit --no-fund
tests/dashboard/node_modules/.bin/tsc --project dashboard/jsconfig.json
exec node --test tests/dashboard/*.test.js
