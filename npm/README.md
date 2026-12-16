# Bunny Hole for Node.js

This evaluation package targets Node 22 or later on Linux x64. It wraps the
[RC 14 executable](https://github.com/zimme/bunny-hole/releases/tag/1.0.0-rc.14).
Its SHA-256 was checked against the GitHub release attestation from commit
`0c714ce2d37ef56503c7c827ab5eb0461b7e7272`. It is not published to npm.

To install from a checkout, run `npm pack` here, then install the tarball in the
consumer project with `BUNNY_HOLE_ALLOW_RC=1 npm install /path/to/package.tgz`.
For offline installation or private releases set `BUNNY_HOLE_BINARY_FILE` to the
downloaded executable. The same pinned checksum applies. The installer passes no
GitHub credentials. A stable version needs a separately verified stable manifest.

Pair the CLI and run a matching connector separately. The application uses the
same private state directory as the connector. Choose an exact automatically
approved name. The connector renews the route while running, even if the
Node process exits without calling close().

```js
const { tunnel } = require('@bunny-hole/cli');
const route = await tunnel(3000, { name: 'api' });
try {
  console.log(route.url);
  await serveUntilShutdown();
} finally {
  await route.close();
}
```

Await either `close()` or `abort()` to release the request. Both use the same
idempotent stop operation. A pending request is released on setup failure if
the CLI returned an ID. If delivery was uncertain, inspect the dashboard before
retrying. Process termination cannot guarantee delivery of a stop command.

## Hosted acceptance

From a Linux x64 consumer project with the package installed and a running
paired connector, use an authorized, inactive hostname with an automatic grant.
This test publicly exposes a disposable loopback HTTP server for 70 seconds.
It uses a random port, verifies the origin before and after renewal and releases
the route. Allow ten minutes for hostname quarantine before reusing the name.

```sh
node /path/to/bunny-hole/scripts/check-hosted-npm.cjs api.example.com
```
