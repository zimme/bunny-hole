import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';

const rawSource = await readFile(new URL('../../src/deploy/deployer.js', import.meta.url), 'utf8');
const testableSource = rawSource.replace(
  'import * as BunnySDK from "@bunny.net/edgescript-sdk";',
  'const BunnySDK = undefined;',
);
const { handleRequest, validateManifest, isVersionTag } = await import(
  'data:text/javascript;base64,' + Buffer.from(testableSource).toString('base64')
);

const SECRET = 'test-webhook-secret-1234567890';
const DIGEST = 'sha256:' + 'a'.repeat(64);
const OWNER_KEY = 'b'.repeat(64);

function sign(body, secret = SECRET) {
  return 'sha256=' + crypto.createHmac('sha256', secret).update(body).digest('hex');
}

function baseEnv(overrides = {}) {
  return {
    CARROTHOLE_REPO: 'zimme/example-deploy',
    CARROTHOLE_APP_ID: 'app-1',
    CARROTHOLE_MGMT_PZ_ID: '10',
    CARROTHOLE_APP_PZ_ID: '11',
    CARROTHOLE_DNS_ZONE_ID: '20',
    BUNNY_API_KEY: 'bnyscpd' + '_test_key_never_leaked',
    GITHUB_WEBHOOK_SECRET: SECRET,
    GITHUB_READ_TOKEN: 'github_pat' + '_test_never_leaked',
    ...overrides,
  };
}

function validManifest(overrides = {}) {
  return {
    domain: 'example.com',
    region: 'SE',
    channel: 'rc',
    version: '1.0.0-rc.33',
    image_digest: DIGEST,
    owner_public_key: OWNER_KEY,
    application_hostnames: ['api.example.com'],
    manage_dns: true,
    ...overrides,
  };
}

test('healthz returns ok without auth', async () => {
  const res = await handleRequest(new Request('https://deployer.b-cdn.net/healthz'), baseEnv());
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true });
});

test('webhook rejects missing or invalid HMAC signature', async () => {
  const body = JSON.stringify({ ref: 'refs/tags/2026.12.26', repository: { full_name: 'zimme/example-deploy' } });
  const res = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: { 'x-github-event': 'push', 'x-hub-signature-256': 'sha256=deadbeef' },
      body,
    }),
    baseEnv(),
  );
  assert.equal(res.status, 401);
});

test('webhook ignores non-matching tags and rejects wrong repo', async () => {
  const wrongRepo = JSON.stringify({ ref: 'refs/tags/2026.12.26', repository: { full_name: 'evil/repo' } });
  const res1 = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: { 'x-github-event': 'push', 'x-hub-signature-256': sign(wrongRepo) },
      body: wrongRepo,
    }),
    baseEnv(),
  );
  assert.equal(res1.status, 403);

  for (const payload of [
    { ref: 'refs/heads/main', repository: { full_name: 'zimme/example-deploy' } },
    { ref: 'refs/tags/wip', repository: { full_name: 'zimme/example-deploy' } },
    { ref: 'refs/tags/backup-old', repository: { full_name: 'zimme/example-deploy' } },
    { ref: 'refs/tags/2026.12.26', deleted: true, repository: { full_name: 'zimme/example-deploy' } },
  ]) {
    const body = JSON.stringify(payload);
    const res = await handleRequest(
      new Request('https://deployer.b-cdn.net/webhook', {
        method: 'POST',
        headers: { 'x-github-event': 'push', 'x-hub-signature-256': sign(body) },
        body,
      }),
      baseEnv(),
    );
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { ok: true, ignored: true });
  }

  // Optional custom prefix still filters strictly when configured.
  const customIgnored = JSON.stringify({ ref: 'refs/tags/1.0.0', repository: { full_name: 'zimme/example-deploy' } });
  const res3 = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: { 'x-github-event': 'push', 'x-hub-signature-256': sign(customIgnored) },
      body: customIgnored,
    }),
    baseEnv({ CARROTHOLE_TAG_PREFIX: 'prod-' }),
  );
  assert.equal(res3.status, 200);
  assert.deepEqual(await res3.json(), { ok: true, ignored: true });

  for (const tag of ['1.0.0', 'v1.2.3-rc.1', '1.0.0+1', '2026.12.26', '2026.12.27.1', '2026-12-26.1']) {
    assert.equal(isVersionTag(tag), true, tag);
  }
  for (const tag of ['wip', 'backup-old', 'deploy-2026-12-26', '2026.13.01']) {
    assert.equal(isVersionTag(tag), false, tag);
  }
});

test('webhook fetches manifest at exact tag and reconciles Bunny without leaking secrets', async () => {
  const calls = [];
  const manifest = validManifest();
  const fakeFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method ?? 'GET', body: init.body ? JSON.parse(init.body) : null });
    if (url.startsWith('https://api.github.com/repos/zimme/example-deploy/contents/carrothole.json')) {
      assert.ok(url.includes('ref=2026.12.26'));
      assert.equal(init.headers.Authorization, 'Bearer ' + 'github_pat' + '_test_never_leaked');
      return new Response(JSON.stringify(manifest), { status: 200 });
    }
    if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 10, Hostnames: [{ Value: 'mgmt.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 11, Hostnames: [{ Value: 'app.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/dnszone/20') {
      return new Response(JSON.stringify({ Id: 20, Records: [] }), { status: 200 });
    }
    return new Response('{}', { status: 200 });
  };

  const body = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    repository: { full_name: 'zimme/example-deploy' },
  });
  const res = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: { 'x-github-event': 'push', 'x-hub-signature-256': sign(body) },
      body,
    }),
    baseEnv(),
    fakeFetch,
  );
  assert.equal(res.status, 200);
  const text = await res.text();
  assert.ok(!text.includes('bnyscpd_'));
  assert.ok(!text.includes('github_pat_'));
  assert.ok(!text.includes(SECRET));
  const json = JSON.parse(text);
  assert.equal(json.ok, true);
  assert.equal(json.tag, '2026.12.26');
  assert.equal(json.version, '1.0.0-rc.33');
  const mgmtPolicy = calls.find((c) => c.url === 'https://api.bunny.net/pullzone/10' && c.method === 'POST');
  const appPolicy = calls.find((c) => c.url === 'https://api.bunny.net/pullzone/11' && c.method === 'POST');
  assert.equal(mgmtPolicy.body.EnableWebSockets, true);
  assert.equal(appPolicy.body.EnableWebSockets, false);
  assert.equal(mgmtPolicy.body.EnableTLS1, false);
  assert.equal(mgmtPolicy.body.EnableSmartCache, false);
  const mgmtCert = calls.find((c) => c.url.includes('/pullzone/loadFreeCertificate?hostname=carrothole.example.com'));
  const mgmtForceSsl = calls.find((c) => c.url === 'https://api.bunny.net/pullzone/10/setForceSSL' && c.method === 'POST');
  assert.ok(mgmtCert);
  assert.deepEqual(mgmtForceSsl?.body, { Hostname: 'carrothole.example.com', ForceSSL: true });
  assert.ok(json.actions.includes('issued tls and enabled ForceSSL for carrothole.example.com'));
});

test('webhook does not enable ForceSSL when loadFreeCertificate fails', async () => {
  const calls = [];
  const manifest = validManifest();
  const fakeFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method ?? 'GET' });
    if (url.startsWith('https://api.github.com/repos/zimme/example-deploy/contents/carrothole.json')) {
      return new Response(JSON.stringify(manifest), { status: 200 });
    }
    if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 10, Hostnames: [{ Value: 'mgmt.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 11, Hostnames: [{ Value: 'app.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/dnszone/20') {
      return new Response(JSON.stringify({ Id: 20, Records: [] }), { status: 200 });
    }
    if (url.startsWith('https://api.bunny.net/pullzone/loadFreeCertificate')) {
      return new Response('pending', { status: 400 });
    }
    return new Response('{}', { status: 200 });
  };

  const body = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    repository: { full_name: 'zimme/example-deploy' },
  });
  const res = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: { 'x-github-event': 'push', 'x-hub-signature-256': sign(body) },
      body,
    }),
    baseEnv(),
    fakeFetch,
  );
  assert.equal(res.status, 200);
  const json = await res.json();
  assert.equal(json.ok, true);
  assert.ok(json.actions.includes('tls pending carrothole.example.com (HTTP 400)'));
  assert.ok(!calls.some((c) => c.url.endsWith('/setForceSSL')));
});

test('validateManifest enforces invariants', () => {
  assert.equal(validateManifest(validManifest()).management_hostname, 'carrothole.example.com');
  assert.throws(() => validateManifest(validManifest({ channel: 'stable', version: '1.0.0-rc.1' })));
  assert.throws(() => validateManifest(validManifest({ application_hostnames: ['carrothole.example.com'] })));
  assert.throws(() => validateManifest(validManifest({ unknown: true })));
});
