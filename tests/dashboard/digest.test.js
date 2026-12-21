import test from 'node:test';
import assert from 'node:assert/strict';
import { digest, enrollmentApprovalDigest, grantCreationDigest, grantDigest, routeDigest } from '../../dashboard/digest.js';

const enrollment = {
  id: 'enr_00112233445566778899aabbccddeeff',
  devicePublicKey: 'ffe215ec22161521602b0ce8c332b9ae2430c7a7f3da665fef78516706682adc' + '00'.repeat(1952),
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
  const expected = '2bcc094af98d541a5edd02ed9b8c2f9731040f8b2539406023cd4b306ef458cb';
  assert.equal(await digest(enrollment), expected);
  assert.notEqual(await digest({ ...enrollment, label: 'other' }), expected);
});

test('approval binds the enrollment and ordered exact grants in one subject', async () => {
  const http = { ...grant, scope: { protocol: 'http', hostname: 'app.example.com' } };
  const tcp = { ...grant, scope: { protocol: 'tcp', ports: { first: 8000, last: 8000 } } };
  const expected = 'faf160ef498e378797c4f63ab6c514c66c8106b6176ca7aacabc6666ecd9321f';
  assert.equal(await enrollmentApprovalDigest(enrollment, [http, tcp]), expected);
  assert.equal(await enrollmentApprovalDigest(enrollment, [http, tcp], true),
    '84e31aa005bccf71ec3dbf4a3897aad39d2453082cd0c77269d522f874342ddd');
  assert.equal(await enrollmentApprovalDigest(enrollment, []), await digest(enrollment));
  for (const grants of [[tcp, http], [http], [http, { ...tcp, persistent: true }]]) {
    assert.notEqual(await enrollmentApprovalDigest(enrollment, grants), expected);
  }
  assert.notEqual(await enrollmentApprovalDigest({ ...enrollment, label: 'other' }, [http, tcp]), expected);
});

test('grant creation digest matches Rust canonical grant encoding', async () => {
  const expected = '3df58701de22a3da48281a2fb66ed6ad95b3ad3a5759e44470b75074db08197f';
  assert.equal(await grantCreationDigest(enrollment.id, grant), expected);
  assert.notEqual(await grantCreationDigest(enrollment.id, { ...grant, expiresAt: grant.expiresAt + 1 }), expected);
});

test('stored grant digest matches Rust revoke subject encoding', async () => {
  const stored = {
    id: 'grt_ffeeddccbbaa99887766554433221100', enrollmentId: enrollment.id,
    ...grant,
  };
  assert.equal(await grantDigest(enrollment.id, stored), 'dd690b5e61212e880c80a35920481dfad34ca8c71fdc6be93aa1c36b96f7cc64');
});

test('route decision digest binds destination, public route, policy and device', async () => {
  assert.equal(await routeDigest(route), 'b491afda08c9353196732cd098cb918853efc4e672e0a9fc48300040bfddb3cc');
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
  for (const devicePublicKey of ['gg'.repeat(1984), '01'.repeat(1983), enrollment.devicePublicKey + '0']) {
    await assert.rejects(digest({ ...enrollment, devicePublicKey }), /public key/);
  }
});

test('zone approval binds limits and distinguishes extensions using the Rust vectors', async () => {
  const terms = { zone: 'dev.example.com', maxLifetimeSeconds: 3600, quota: 1, expiresAt: 1800000000 };
  const expected = '687a0f9fd704d83f4bfdf413e0f29091aee04db344895d902a2582770261d25c';
  assert.equal(await enrollmentApprovalDigest(enrollment, [], false, terms), expected);
  assert.equal(await enrollmentApprovalDigest(enrollment, [], true, terms),
    '16fad18c605cf892230d6fe86e67f6e0f5b6dd42696f679ff68579cba5727692');
  for (const change of [{zone: 'other.example.com'}, {quota: 2}, {expiresAt: 1800000001}, {maxLifetimeSeconds: 60}]) {
    assert.notEqual(await enrollmentApprovalDigest(enrollment, [], false, {...terms, ...change}), expected);
  }
});
