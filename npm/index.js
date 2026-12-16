'use strict';
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { executable } = require('./scripts/install');
const execute = promisify(execFile);

/** @param {string[]} args */
async function call(args) {
  try {
    const { stdout } = await execute(executable(), args, { timeout: 10000, maxBuffer: 4096 });
    return stdout.trim();
  } catch {
    throw new Error('Bunny Hole command failed. Check the connector and dashboard before retrying.');
  }
}

/**
 * Request an HTTP route from the local connector. Await close() during shutdown.
 * @param {number} port Loopback service port.
 * @param {{name?: string}} [options] Optional exact subdomain label.
 * @returns {Promise<Readonly<{id:string, url:string, close:()=>Promise<void>, abort:()=>Promise<void>}>>}
 */
async function tunnel(port, { name } = {}) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new RangeError('Invalid port');
  const args = ['http', String(port)];
  if (name !== undefined) {
    if (typeof name !== 'string' || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(name)) throw new Error('Invalid label');
    args.push('--name', name);
  }
  const result = await call(args);
  const id = /^(req_[a-f0-9]{32}) /.exec(result)?.[1];
  if (!id) throw new Error('Unknown route result. Inspect the dashboard.');
  let stopping;
  function close() {
    stopping ??= call(['stop', id]).then(reply => {
      if (!reply.startsWith(id + ' ') || !reply.endsWith(' Released')) throw new Error('Release unconfirmed');
    }).catch(error => { stopping = undefined; throw error; });
    return stopping;
  }
  const match = /^req_[a-f0-9]{32} serving ([a-z0-9.-]+)$/.exec(result);
  if (!match || (name && match[1].split('.')[0] !== name)) {
    await close();
    throw new Error('Route unavailable or awaiting approval');
  }
  return Object.freeze({ id, url: 'https://' + match[1], close, abort: close });
}
module.exports = { tunnel };
