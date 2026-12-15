#!/usr/bin/env node
'use strict';
const { spawn } = require('node:child_process');
const { executable } = require('../scripts/install');
try {
  const child = spawn(executable(), process.argv.slice(2), { stdio: 'inherit' });
  for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => child.kill(signal));
  child.on('error', () => { console.error('Unable to start Bunny Hole'); process.exitCode = 1; });
  child.on('exit', code => { process.exitCode = code ?? 1; });
} catch {
  console.error('Bunny Hole executable missing, unsupported or invalid');
  process.exitCode = 1;
}
