'use strict';

// Run from a consumer project with the installed package and a paired connector.
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { once } = require('node:events');
const { createServer } = require('node:http');
const { createRequire } = require('node:module');
const { setTimeout: delay } = require('node:timers/promises');

async function main() {
  const hostname = process.argv[2];
  assert.match(hostname ?? '', /^[a-z0-9-]+(?:\.[a-z0-9-]+){2,}$/);
  const { tunnel } = createRequire(process.cwd() + '/package.json')('@bunny-hole/cli');
  const proof = randomUUID();
  const server = createServer((request, response) => {
    response.setHeader('Cache-Control', 'no-store');
    response.end(proof);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const url = 'https://' + hostname;
  const probe = () => fetch(url + '/' + randomUUID(), {
    redirect: 'manual', signal: AbortSignal.timeout(10000),
  });
  try {
    assert.equal((await probe()).status, 404, 'expected an inactive hostname');
    const route = await tunnel(server.address().port, { name: hostname.split('.')[0] });
    try {
      assert.equal(route.url, url);
      for (const wait of [0, 70000]) {
        await delay(wait);
        const response = await probe();
        assert.equal(response.status, 200);
        assert.ok(await response.text() === proof, 'unexpected origin');
        console.log(wait ? 'renewed route passed' : 'initial route passed');
      }
    } finally {
      await route.close();
    }
    assert.equal((await probe()).status, 404, 'route still reachable after release');
    console.log('release passed');
  } finally {
    server.close();
    server.closeAllConnections();
  }
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
