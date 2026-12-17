import test from 'node:test';
import assert from 'node:assert/strict';
import { digest, enrollmentApprovalDigest, grantCreationDigest, grantDigest, routeDigest } from '../../dashboard/digest.js';

const enrollment = {
  id: 'enr_00112233445566778899aabbccddeeff',
  devicePublicKey: 'ffe215ec22161521602b0ce8c332b9ae2430c7a7f3da665fef78516706682adc',
  label: 'laptop',
  verificationPhrase: '41c9-1be2-2393-71a8',
};
const grant = {
  scope: { protocol: 'tcp', ports: { first: 8000, last: 8001 } },
  consent: 'confirm', privateNetwork: false, persistent: false,
  maxLifetimeSeconds: 3600, quota: 1, expiresAt: 1800000000,
};
const route = {
  id: `req_${'01'.repeat(16)}`,
  enrollmentId: enrollment.id,
  grantId: `grt_${'03'.repeat(16)}`,
  public: { protocol: 'tcp', port: 3100 },
  destination: { scheme: 'tcp', address: '127.0.0.1', port: 22 },
  privateNetwork: false, persistent: false, lifetimeSeconds: 60,
  expiresAt: 1700000060, policyRevision: 2,
};

test('enrollment command subject matches the Rust canonical digest', async () => {
  const expected = '2116e527361e3986031ea8fa7747cf1da9d0834eaac0c8523db67451c59dfde4';
  assert.equal(await digest(enrollment), expected);
  assert.notEqual(await digest({ ...enrollment, label: 'other' }), expected);
});

test('approval binds the enrollment and ordered exact grants in one subject', async () => {
  const http = { ...grant, scope: { protocol: 'http', hostname: 'app.example.com' } };
  const tcp = { ...grant, scope: { protocol: 'tcp', ports: { first: 8000, last: 8000 } } };
  const expected = 'ca339e3a529ef925b9620c877ca61f52672644676295daec79d9aecb04e6142e';
  assert.equal(await enrollmentApprovalDigest(enrollment, [http, tcp]), expected);
  assert.equal(await enrollmentApprovalDigest(enrollment, [http, tcp], true),
    '79a67414e3367be298e868deea3b15e27a5f4aee3b482d0c1472d274914cc9dc');
  assert.equal(await enrollmentApprovalDigest(enrollment, []), await digest(enrollment));
  for (const grants of [[tcp, http], [http], [http, { ...tcp, persistent: true }]]) {
    assert.notEqual(await enrollmentApprovalDigest(enrollment, grants), expected);
  }
  assert.notEqual(await enrollmentApprovalDigest({ ...enrollment, label: 'other' }, [http, tcp]), expected);
});

test('grant creation digest matches Rust canonical grant encoding', async () => {
  const expected = '91d70da14cea78779b5571ee34ad2733d03fd510db70175833b104f7ed6ad2dc';
  assert.equal(await grantCreationDigest(enrollment.id, grant), expected);
  assert.notEqual(await grantCreationDigest(enrollment.id, { ...grant, expiresAt: grant.expiresAt + 1 }), expected);
});

test('stored grant digest matches Rust revoke subject encoding', async () => {
  const stored = {
    id: 'grt_ffeeddccbbaa99887766554433221100', enrollmentId: enrollment.id,
    ...grant,
  };
  assert.equal(await grantDigest(enrollment.id, stored), 'b1ebfce7765fca21fda241f1e53ebdbdc76bb89142abb189d935479c6cdc69ad');
});

test('route decision digest binds destination, public route, policy and device', async () => {
  assert.equal(await routeDigest(route), '8f5a7b7a41bc5a3eb8c645084bc9ffb398b72aadcf0014b30e744f13d65773ef');
  for (const changed of [
    { destination: { ...route.destination, port: 23 } },
    { public: { ...route.public, port: 3101 } },
    { destination: { ...route.destination, address: '::1' } },
    { privateNetwork: true }, { persistent: true },
    { enrollmentId: `enr_${'02'.repeat(16)}` },
  ]) {
    assert.notEqual(await routeDigest({ ...route, ...changed }), await routeDigest(route));
  }
  await assert.rejects(() => routeDigest({ ...route, destination: { ...route.destination, port: 0 } }));
});

test('approval rejects malformed keys and enrollment IDs before requesting a proof', async () => {
  await assert.rejects(digest({ ...enrollment, id: 'dev_' + '01'.repeat(16) }), /identifier/);
  for (const devicePublicKey of ['gg'.repeat(32), '01'.repeat(31), enrollment.devicePublicKey + '0']) {
    await assert.rejects(digest({ ...enrollment, devicePublicKey }), /public key/);
  }
});

test('zone approval binds limits and distinguishes extensions using the Rust vectors', async () => {
  const terms = { zone: 'dev.example.com', maxLifetimeSeconds: 3600, quota: 1, expiresAt: 1800000000 };
  const expected = 'e23302c9bc272d947fb6c17ddf13a6f45da52978ca9046bead597546fa122d97';
  assert.equal(await enrollmentApprovalDigest(enrollment, [], false, terms), expected);
  assert.equal(await enrollmentApprovalDigest(enrollment, [], true, terms),
    'b6f50e1eebb2900317b6a4eebbee232114386c43744e98a9378e53eabd0c96df');
  for (const change of [{zone: 'other.example.com'}, {quota: 2}, {expiresAt: 1800000001}, {maxLifetimeSeconds: 60}]) {
    assert.notEqual(await enrollmentApprovalDigest(enrollment, [], false, {...terms, ...change}), expected);
  }
});
