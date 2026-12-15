import test from 'node:test';
import assert from 'node:assert/strict';
import { createGrant, createGrantListLoader, decideRoute, revokeGrant } from '../../dashboard/grants.js';
import { grantCreationDigest, grantDigest, routeDigest } from '../../dashboard/digest.js';

const device = { id: 'enr_00112233445566778899aabbccddeeff', status: 'active', revision: 7 };
const spec = {
  scope: { protocol: 'http', hostname: 'app.example.com' }, consent: 'confirm',
  privateNetwork: false, persistent: false, maxLifetimeSeconds: 3600,
  quota: 1, expiresAt: 1800000000,
};
const sampleRoute = {
  id: `req_${'01'.repeat(16)}`, enrollmentId: device.id,
  grantId: `grt_${'03'.repeat(16)}`,
  public: { protocol: 'tcp', port: 3100 },
  destination: { scheme: 'tcp', address: '127.0.0.1', port: 22 },
  privateNetwork: false, persistent: false, lifetimeSeconds: 60,
  expiresAt: 1700000060, policyRevision: 2, status: 'awaiting', confirmBy: 1700000020,
};

test('grant creation binds passkey proof and write to active enrollment revision', async () => {
  const subject = await grantCreationDigest(device.id, spec);
  const calls = [];
  const result = await createGrant(device, spec, {
    request(path, options) {
      calls.push({ path, body: JSON.parse(options.body) });
      return path.endsWith('/commands/challenges')
        ? { scope: { purpose: 'command', action: 'grant.change', subject, expectedRevision: device.revision }, options: { verifier: 'passkey', ceremony: 'ceremony-1' } }
        : { id: 'grt_example' };
    },
    getAssertion(options) { assert.equal(options.ceremony, 'ceremony-1'); return { credentialId: 'synthetic' }; },
  });
  assert.equal(result.id, 'grt_example');
  assert.deepEqual(calls.map(({ path }) => path), [
    '/owner/commands/challenges', `/owner/enrollments/${device.id}/grants`,
  ]);
  assert.deepEqual(calls[0].body, { verifier: 'passkey', action: 'grant.change', subject, expectedRevision: 7 });
  assert.deepEqual(calls[1].body.authorization, {
    ceremony: 'ceremony-1', verifier: 'passkey', action: 'grant.change', subject,
    expectedRevision: 7, assertion: { credentialId: 'synthetic' },
  });
});

test('grant creation refuses mismatched challenge before passkey or write', async () => {
  const calls = [];
  let assertions = 0;
  await assert.rejects(() => createGrant(device, spec, {
    request(path) { calls.push(path); return { scope: { purpose: 'command', action: 'grant.change', subject: 'wrong', expectedRevision: 7 }, options: { verifier: 'passkey' } }; },
    getAssertion() { assertions++; return {}; },
  }), /Mismatched grant challenge/);
  assert.deepEqual(calls, ['/owner/commands/challenges']);
  assert.equal(assertions, 0);
  await assert.rejects(() => createGrant({ ...device, status: 'revoked' }, spec, { request() {}, getAssertion() {} }), /active device/);
});

test('grant revocation recomputes digest and sends flat passkey proof', async () => {
  const grant = {
    id: 'grt_ffeeddccbbaa99887766554433221100', enrollmentId: device.id,
    status: 'active', scope: { protocol: 'tcp', ports: { first: 8000, last: 8001 } },
    consent: 'confirm', privateNetwork: false, persistent: false,
    maxLifetimeSeconds: 3600, quota: 1, expiresAt: 1800000000,
  };
  grant.digest = await grantDigest(device.id, grant);
  const calls = [];
  const result = await revokeGrant(device, grant, {
    request(path, options) {
      calls.push({ path, body: options.body ? JSON.parse(options.body) : undefined });
      return path.endsWith('/commands/challenges')
        ? { scope: { purpose: 'command', action: 'grant.change', subject: grant.digest, expectedRevision: 7 }, options: { ceremony: 'revoke-ceremony', verifier: 'passkey' } }
        : { revision: 8 };
    }, getAssertion: () => ({ credentialId: 'synthetic' }),
  });
  assert.equal(result.revision, 8);
  assert.deepEqual(calls.map(({ path }) => path), [
    '/owner/commands/challenges', `/owner/grants/${grant.id}/revoke`,
  ]);
  assert.equal(calls[1].body.subject, grant.digest);
  assert.equal(calls[1].body.expectedRevision, 7);
  await assert.rejects(() => revokeGrant(device, { ...grant, scope: { protocol: 'tcp', ports: { first: 9000, last: 9001 } } }, { request() {}, getAssertion() {} }), /details changed/);
});

test('route decisions bind reviewed route digest and expected device revision', async () => {
  const route = { ...sampleRoute, digest: await routeDigest(sampleRoute) };
  for (const choice of ['confirm', 'deny']) {
    const paths = [];
    await decideRoute(device, route, choice, {
      request(path, options) {
        paths.push(path);
        const body = JSON.parse(options.body);
        assert.equal(body.subject, route.digest);
        assert.equal(body.expectedRevision, device.revision);
        assert.equal(body.action, `request.${choice}`);
        return { scope: { purpose: 'command', ...body }, options: { ceremony: 'proof', verifier: 'passkey' } };
      }, getAssertion: () => ({}),
    });
    assert.deepEqual(paths, ['/owner/commands/challenges', `/owner/route-requests/${route.id}/${choice}`]);
    for (const changed of [
      { destination: { ...route.destination, port: 23 } },
      { public: { ...route.public, port: 3101 } },
      { destination: { ...route.destination, address: '::1' } },
      { privateNetwork: true }, { persistent: true },
      { enrollmentId: `enr_${'02'.repeat(16)}` },
    ]) {
      await assert.rejects(() => decideRoute(device, { ...route, ...changed }, choice, {
        request() { throw new Error('must reject before requesting challenge'); }, getAssertion() {},
      }));
    }
  }
  await assert.rejects(() => decideRoute(device, route, 'approve', { request() {}, getAssertion() {} }), /Refresh the request/);
});

test('active grant loader discards stale selections and clears pending data', async () => {
  const pending = new Map();
  const states = [];
  const loader = createGrantListLoader((path) => new Promise((resolve) => pending.set(path, resolve)), (state) => states.push(state));
  const a = loader.load('enr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
  const b = loader.load('enr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');
  pending.get('/owner/enrollments/enr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/grants')([]);
  await a;
  pending.get('/owner/enrollments/enr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/grants')([{ enrollmentId: 'enr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', status: 'active', id: 'grt_1' }]);
  await b;
  assert.equal(states.at(-1).enrollmentId, 'enr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');
  assert.equal(states.at(-1).grants.length, 1);
  const stale = loader.load('enr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');
  loader.clear();
  pending.get('/owner/enrollments/enr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/grants')([{ enrollmentId: 'enr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', status: 'active', id: 'grt_2' }]);
  await stale;
  assert.deepEqual(states.at(-1), { enrollmentId: '', grants: [], loading: false, error: '' });
});
