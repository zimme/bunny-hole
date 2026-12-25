import test from 'node:test';
import assert from 'node:assert/strict';
import { digest, enrollmentApprovalDigest } from '../../dashboard/digest.js';

const sampleRoute = {
  id: `req_${'01'.repeat(16)}`,
  enrollmentId: 'enr_00112233445566778899aabbccddeeff',
  grantId: `grt_${'03'.repeat(16)}`,
  public: { protocol: 'tcp', port: 3100 },
  destination: { scheme: 'tcp', address: '127.0.0.1', port: 22 },
  privateNetwork: false, persistent: false, lifetimeSeconds: 60,
  expiresAt: 1700000060, policyRevision: 2, status: 'awaiting', confirmBy: 1700000020,
};

const pending = {
  id: 'enr_112233445566778899aabbccddeeff00', status: 'pending',
  label: 'Server', revision: 3, createdAt: 100, verificationPhrase: '41c9-1be2-2393-71a8',
  devicePublicKey: 'ffe215ec22161521602b0ce8c332b9ae2430c7a7f3da665fef78516706682adc' + '00'.repeat(1952),
};

test('dashboard runs distinct passkey registration, sign-in, approval, grant and sign-out flows', async () => {
  const elements = new Map();
  const submit = { disabled: true };
  function element(tagName) {
    const listeners = new Map();
    return {
      value: '', disabled: false, textContent: '', hidden: false, checked: false,
      tagName, isConnected: true, dataset: {}, get children() { return this.childNodes; },
      open: false, childNodes: [], onsubmit: async () => {},
      get lastElementChild() { return this.childNodes.at(-1); },
      insertBefore(node, anchor) { this.childNodes.splice(this.childNodes.indexOf(anchor), 0, node); },
      async toggle(open) { this.open = open; await listeners.get('toggle')?.(); },
      append(...nodes) { this.childNodes.push(...nodes); },
      replaceChildren(...nodes) { this.childNodes = nodes; },
      addEventListener(name, callback) { listeners.set(name, callback); },
      async click() { await listeners.get('click')?.({ preventDefault() {} }); },
      input() { listeners.get('input')?.(); },
      focus() {},
      showModal() { this.open = true; }, close() { this.open = false; },
      reset() {
        getElementById('approval-verified').checked = false;
        getElementById('approval-identity-only').checked = false;
        getElementById('approval-host').value = '';
      },
      querySelector() { return submit; }, reportValidity() { return true; },
      async submit() { const event = { preventDefault() {} }; await this.onsubmit(event); await listeners.get('submit')?.(event); },
    };
  }
  const getElementById = (id) => {
    if (!elements.has(id)) elements.set(id, element());
    return elements.get(id);
  };
  getElementById('grant-protocol').value = 'http';
  const hostname = 'carrothole.example.com';
  const calls = [];
  const bodies = [];
  let assertions = 0;
  let holdAssertion, holdOverview, holdRequests;
  let passkeyItems = [
    { id: 'pk_1111111111111111', digest: 'a'.repeat(64), createdAt: 100, lastUsedAt: 200 },
    { id: 'pk_2222222222222222', digest: 'b'.repeat(64), createdAt: 150, lastUsedAt: null },
  ];
  let addPasskeyRpId = hostname;
  const replies = [
    { ceremony: 'offline' },
    { ceremony: 'webauthn', rpId: hostname, userId: 'AQ', challenge: 'Ag', excludeCredentials: [] },
  ];
  const replacements = {
    document: { getElementById, createElement: element },
    Option: class { constructor(label, value) { this.label = label; this.value = value; } },
    location: { hostname }, PublicKeyCredential: class {},
    navigator: { credentials: {
      async get({ signal }) {
        assertions++;
        await holdAssertion?.(signal);
        const data = new Uint8Array([6]);
        return { rawId: data, response: { clientDataJSON: data, authenticatorData: data, signature: data, userHandle: null } };
      },
      create({ publicKey }) {
        assert.deepEqual(publicKey.challenge, new Uint8Array([2]));
        return { rawId: new Uint8Array([3]), response: { clientDataJSON: new Uint8Array([4]), attestationObject: new Uint8Array([5]) } };
      },
    } },
    fetch(path, options) {
      calls.push(path);
      if (path.endsWith('/overview') && holdOverview) return holdOverview;
      if (path.includes('/route-requests?') && holdRequests) return holdRequests;
      if (path.endsWith('/sign-in/resume')) {
        assert.equal(options.method, 'POST');
        assert.equal(options.credentials, 'same-origin');
        return Response.json({ error: { code: 'unauthorized' } }, { status: 401 });
      }
      if (options.body) bodies.push(JSON.parse(String(options.body)));
      const authOptions = { ceremony: 'signin', challenge: 'AQ', rpId: hostname, allowCredentials: ['Aw'], verifier: 'passkey' };
      if (path.endsWith('/sign-in/challenges')) return Response.json(authOptions);
      if (path.endsWith('/sign-in/finish')) return new Response(null, { status: 204, headers: { 'X-Carrothole-CSRF': 'test-csrf' } });
      if (path.endsWith('/overview')) return Response.json({ reservations: [{ hostname: 'app.example.com', persistent: true, state: 'offline', serving: false, device: 'Laptop' }, {hostname: 'api.example.com', persistent: false, state: 'ready', serving: true}, {hostname: 'stale.example.com', persistent: false, state: 'ready', serving: false }, {hostname: 'new.example.com', persistent: false, state: 'provisioning', serving: false}, {hostname: 'conflict.example.com', persistent: false, state: 'failed', serving: false}], events: [{ event: 'approved', at: 100 }] });
      if (path.includes('/enrollments?')) return Response.json({ items: [{ id: 'enr_00112233445566778899aabbccddeeff', status: 'active', activeGrants: 1, pendingRequests: 2, devicePublicKey: pending.devicePublicKey, label: 'Laptop', revision: 1, createdAt: 100, verificationPhrase: 'code' }, pending], suggestions: { trustedHttpZone: 'dev.example.com', http: ['app.example.com', '*.example.com', 'app.example.com'], tcp: [2222, 0, '2223'], udp: [5353, 65536] } });
      if (path.endsWith('/commands/challenges')) return Response.json({ options: authOptions, scope: { purpose: 'command', ...JSON.parse(String(options.body)) } });
      if (path.includes('/route-requests?')) return Response.json({ snapshot: 'page', items: [sampleRoute], nextPageToken: null });
      if (path.endsWith('/grants')) return Response.json(options.method === 'POST' ? { id: 'synthetic' } : []);
      if (path === '/api/v1/owner/passkeys') return Response.json({ revision: 7, digest: 'c'.repeat(64), items: passkeyItems });
      if (path.endsWith('/owner/passkeys/add/options')) return Response.json({ ceremony: 'add-pk', rpId: addPasskeyRpId, userId: 'AQ', challenge: 'Ag', timeoutMs: 60000, excludeCredentials: [] });
      if (path.endsWith('/owner/passkeys/add/finish')) {
        passkeyItems = [...passkeyItems, { id: 'pk_3333333333333333', digest: 'd'.repeat(64), createdAt: 300, lastUsedAt: null }];
        return new Response(null, { status: 204 });
      }
      if (path.includes('/owner/passkeys/') && path.endsWith('/remove')) {
        const target = decodeURIComponent(path.split('/').at(-2));
        passkeyItems = passkeyItems.filter((item) => item.id !== target);
        return new Response(null, { status: 204 });
      }
      return replies.length ? Response.json(replies.shift()) : new Response(null, { status: 204 });
    },
  };
  const saved = new Map();
  try {
    for (const [key, value] of Object.entries(replacements)) {
      saved.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
      Object.defineProperty(globalThis, key, { configurable: true, value });
    }
    await import(`../../dashboard/app.js?node-test=${Date.now()}`);
    assert.deepEqual(calls.splice(0), ['/api/v1/owner/sign-in/resume']);
    await getElementById('challenge-button').click();
    assert.equal(submit.disabled, false);
    const signature = getElementById('owner-signature');
    signature.value = 'synthetic';
    await getElementById('registration-form').submit();
    assert.equal(signature.value, '');
    assert.equal(submit.disabled, true);
    assert.deepEqual(calls, ['challenges', 'options', 'finish'].map((part) => `/api/v1/owner/passkeys/${part}`));
    assert.deepEqual(bodies, [
      { ceremony: 'offline', signature: 'synthetic' },
      { ceremony: 'webauthn', credentialId: 'Aw', clientDataJSON: 'BA', attestationObject: 'BQ' },
    ]);
    assert.match(getElementById('notice').textContent, /^Passkey registered/);
    const field = getElementById;
    for (const [name, value] of Object.entries({ protocol: 'http', host: 'app.example.com', consent: 'confirm', expiry: '86400', 'route-lifetime': '3600', quota: '1' })) field(`grant-${name}`).value = value;
    await field('sign-in-button').click();
    assert.equal(field('workspace').hidden, false);
    assert.equal(field('devices').childNodes.length, 2);
    assert.equal(field('persistent-count').textContent, '1');
    assert.equal(field('serving-count').textContent, '1');
    assert.equal(field('reservations').childNodes[0].childNodes[0].tagName, 'a');
    assert.equal(field('reservations').childNodes[0].childNodes[0].href, 'https://app.example.com');
    assert.equal(field('reservations').childNodes[0].childNodes[0].rel, 'noopener noreferrer');
    assert.equal(field('reservations').childNodes[0].childNodes[1].textContent, 'Laptop · Persistent');
    assert.equal(field('reservations').childNodes[3].childNodes[2].textContent, 'Setting up DNS and HTTPS');
    assert.equal(field('reservations').childNodes[4].childNodes[2].textContent, 'Publication blocked');
    assert.equal(field('activity').childNodes.length, 1);
    const [waiting, laptop] = field('devices').childNodes;
    assert.equal(laptop.tagName, 'details');
    assert.equal(laptop.childNodes[0].tagName, 'summary');
    assert.equal(waiting.childNodes[1].textContent, 'Review');
    assert.equal(waiting.childNodes[2].textContent, 'Deny');
    assert.equal(field('device-access').hidden, true);
    assert.ok(!calls.some(path => path.endsWith('/grants')));
    await field('filter-pending').click();
    assert.equal(field('pending-count').textContent, '2');
    assert.equal(laptop.childNodes[0].childNodes[1].textContent, '2 to review');
    assert.equal(laptop.childNodes[0].childNodes[0].childNodes[1].textContent, '1 active grant');
    assert.equal(laptop.hidden, false);
    assert.equal(waiting.hidden, false);
    await field('filter-active').click();
    assert.equal(laptop.hidden, false);
    assert.equal(waiting.hidden, true);
    await field('clear-devices').click();
    assert.equal(waiting.hidden, false);
    await field('filter-serving').click();
    assert.deepEqual(field('reservations').childNodes.map(row => row.hidden), [true, false, true, true, true]);
    await field('filter-persistent').click();
    assert.deepEqual(field('reservations').childNodes.map(row => row.hidden), [false, true, true, true, true]);
    await field('filter-persistent').click();
    assert.ok(field('reservations').childNodes.every(row => !row.hidden));
    await laptop.toggle(true);
    assert.equal(laptop.childNodes[1], field('device-access'));
    assert.equal(field('device-access').hidden, false);
    assert.equal(field('device-requests').hidden, false);
    assert.equal(field('request-list').childNodes.length, 1);
    field('advanced-grant').open = true;
    await laptop.toggle(false);
    assert.equal(field('device-access').hidden, true);
    assert.equal(field('request-list').childNodes.length, 0);
    assert.equal(field('advanced-grant').open, false);
    const delayed = Promise.withResolvers();
    holdRequests = delayed.promise;
    const opening = laptop.toggle(true);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(field('device-access').inert, true);
    assert.equal(field('extend-access').hidden, true);
    assert.equal(field('device-requests').hidden, true);
    delayed.resolve(Response.json({snapshot: 'page', items: []}));
    await opening;
    holdRequests = null;
    assert.equal(field('device-access').inert, false);
    assert.equal(field('device-requests').hidden, true);
    field('grant-host').value = 'app.example.com';
    field('advanced-grant').open = true;
    await field('filter-active').click();
    const refresh = Promise.withResolvers();
    holdOverview = refresh.promise;
    const refreshing = field('refresh').click();
    assert.equal(field('refresh').disabled, true);
    assert.equal(field('devices').childNodes[1], laptop);
    assert.equal(field('reservations').childNodes.length, 5);
    assert.equal(field('serving-count').textContent, '1');
    assert.equal(field('device-access').hidden, false);
    refresh.resolve(new Response(null, {status: 503}));
    await refreshing;
    assert.equal(field('refresh').disabled, false);
    assert.match(field('notice').textContent, /previous snapshot/);
    assert.equal(field('devices').childNodes[1], laptop);
    holdOverview = null;
    await field('refresh').click();
    assert.equal(field('notice').hidden, true);
    assert.equal(field('filter-active').ariaPressed, 'true');
    assert.equal(field('devices').childNodes[1].open, true);
    assert.equal(field('advanced-grant').open, true);
    assert.equal(field('grant-host').value, 'app.example.com');
    await field('clear-devices').click();
    await field('grant-form').submit();
    assert.match(field('notice').textContent, /Grant created/);
    assert.ok(calls.includes('/api/v1/owner/enrollments/enr_00112233445566778899aabbccddeeff/grants'));
    assert.equal(field('request-list').childNodes.length, 1);
    const grantIndex = calls.findIndex((path) => path.endsWith('/grants'));
    const requestIndex = calls.findIndex((path) => path.includes('/route-requests?'));
    assert.ok(grantIndex >= 0 && requestIndex > grantIndex);
    const openApproval = () => field('devices').childNodes[0].childNodes[1].click();
    const dialog = field('approval-dialog');
    const form = field('approval-form');
    for (const [name, value, label] of [['expiry', '86400', '1 day'], ['lifetime', '3600', '1 hour']]) {
      field(`approval-${name}`).value = value;
      field(`approval-${name}`).selectedOptions = [{ textContent: label }];
    }
    field('approval-quota').value = '1';
    await openApproval();
    assert.equal(dialog.open, true);
    assert.equal(field('approval-phrase').textContent, pending.verificationPhrase);
    assert.equal(field('approval-submit').textContent, 'Approve without route access');
    const initialRequestCount = calls.length;
    await form.submit();
    await field('approval-cancel').click();
    assert.equal(dialog.open, false);
    assert.equal(calls.length, initialRequestCount);

    await openApproval();
    field('approval-verified').checked = true;
    const initialAssertionCount = assertions;
    await form.submit();
    assert.equal(assertions, initialAssertionCount);
    field('approval-identity-only').checked = true;
    await form.submit();
    assert.equal(assertions, initialAssertionCount + 1);
    assert.equal(dialog.open, false);
    assert.equal(bodies.at(-1).subject, await digest(pending));
    assert.equal(Object.hasOwn(bodies.at(-1), 'initialGrants'), false);

    await openApproval();
    field('approval-verified').checked = true;
    const choices = field('approval-scopes').childNodes;
    assert.deepEqual(choices.map((label) => label.childNodes[1].textContent), [
      'HTTP · app.example.com', 'TCP · 2222', 'UDP · 5353',
    ]);
    for (const label of choices) label.childNodes[0].checked = true;
    field('approval-host').value = '*.example.com';
    await field('approval-add-host').click();
    assert.match(field('approval-scope-message').textContent, /without a scheme, port or wildcard/);
    field('approval-host').value = 'Manual.example.com';
    await field('approval-add-host').click();
    field('approval-persistent').checked = true;
    form.input();
    assert.match(field('approval-review').textContent, /allowed automatically.*Persistent routes allowed/);
    await form.submit();
    const [challenge, approval] = bodies.slice(-2);
    assert.equal(assertions, initialAssertionCount + 2);
    assert.equal(challenge.expectedRevision, pending.revision);
    assert.equal(Object.hasOwn(challenge, 'initialGrants'), false);
    assert.deepEqual(approval.initialGrants.map((grant) => grant.scope), [
      { protocol: 'http', hostname: 'app.example.com' },
      { protocol: 'tcp', ports: { first: 2222, last: 2222 } },
      { protocol: 'udp', ports: { first: 5353, last: 5353 } },
      { protocol: 'http', hostname: 'manual.example.com' },
    ]);
    for (const grant of approval.initialGrants) {
      assert.equal(grant.privateNetwork, false);
      assert.equal(grant.persistent, true);
      assert.equal(grant.consent, 'automatic');
      assert.equal(grant.quota, 1);
      assert.equal(grant.maxLifetimeSeconds, 3600);
    }
    assert.equal(challenge.subject, await enrollmentApprovalDigest(pending, approval.initialGrants));
    assert.equal(challenge.subject, approval.subject);

    await openApproval();
    field('approval-verified').checked = true;
    field('approval-identity-only').checked = true;
    const approvalWrites = () => calls.filter((path) => path.endsWith('/approve')).length;
    const writesBeforeCancel = approvalWrites();
    const { promise: passkeyStarted, resolve: startPasskey } = Promise.withResolvers();
    const { promise: passkeyFinished, resolve: finishPasskey } = Promise.withResolvers();
    holdAssertion = (signal) => { startPasskey(signal); return passkeyFinished; };
    const cancelled = form.submit();
    const signal = await passkeyStarted;
    await form.submit();
    await field('approval-cancel').click();
    assert.equal(signal.aborted, true);
    finishPasskey();
    await cancelled;
    assert.equal(dialog.open, false);
    assert.equal(assertions, initialAssertionCount + 3);
    assert.equal(approvalWrites(), writesBeforeCancel);
    holdAssertion = undefined;
    const extend = field('extend-access');
    assert.equal(extend.hidden, false);
    extend.onclick();
    assert.equal(field('approval-verified').disabled, true);
    assert.equal(field('approval-submit').disabled, true);
    await form.submit();
    assert.equal(approvalWrites(), writesBeforeCancel);
    await field('approval-trusted').click();
    assert.ok(field('approval-scopes').childNodes.every(label => label.childNodes[0].checked));
    assert.equal(field('approval-dynamic').checked, true);
    assert.equal(field('approval-confirm').disabled, true);
    assert.equal(field('approval-persistent').disabled, true);
    await field('approval-restricted').click();
    assert.equal(field('approval-dynamic').checked, false);
    assert.ok(field('approval-scopes').childNodes.every(label => !label.childNodes[0].checked));
    await field('approval-trusted').click();
    await form.submit();
    const extension = bodies.at(-1);
    assert.equal(extension.extendAccess, true);
    assert.equal(extension.initialGrants.length, 3);
    const laptopIdentity = { id: sampleRoute.enrollmentId, devicePublicKey: pending.devicePublicKey, label: 'Laptop', verificationPhrase: 'code' };
    assert.deepEqual(extension.trustedHttp, { zone: 'dev.example.com', quota: 1, maxLifetimeSeconds: 604800, expiresAt: extension.initialGrants[0].expiresAt });
    assert.equal(extension.subject, await enrollmentApprovalDigest(laptopIdentity, extension.initialGrants, true, extension.trustedHttp));
    assert.notEqual(extension.subject, await enrollmentApprovalDigest(laptopIdentity, extension.initialGrants));
    for (const grant of extension.initialGrants) {
      assert.equal(grant.consent, 'automatic');
      assert.equal(grant.privateNetwork, false);
      assert.equal(grant.persistent, false);
      assert.equal(grant.maxLifetimeSeconds, 604800);
      assert.ok(grant.expiresAt > Date.now() / 1000 + 364 * 86400);
    }
    assert.equal(approvalWrites(), writesBeforeCancel + 1);
    const flush = async () => { for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve)); };
    await field('passkeys-section').toggle(true);
    await flush();
    assert.equal(field('passkey-list').childNodes.length, 2);
    assert.equal(field('passkeys-message').textContent, '2 active passkeys.');
    assert.equal(field('passkey-list').childNodes[0].childNodes[1].disabled, false);
    addPasskeyRpId = 'evil.example.com';
    await field('add-passkey-button').click();
    await flush();
    assert.match(field('notice').textContent, /Mismatched registration ceremony/);
    assert.equal(passkeyItems.length, 2);
    addPasskeyRpId = hostname;
    await field('add-passkey-button').click();
    await flush();
    assert.equal(field('notice').textContent, 'Additional passkey registered.');
    assert.equal(field('passkey-list').childNodes.length, 3);
    assert.equal(field('passkeys-message').textContent, '3 active passkeys.');
    await field('passkey-list').childNodes[1].childNodes[1].click();
    await flush();
    assert.equal(field('notice').textContent, 'Passkey removed.');
    assert.equal(field('passkey-list').childNodes.length, 2);
    await field('sign-out').click();
    assert.equal(field('request-list').childNodes.length, 0);
    assert.equal(field('passkey-list').childNodes.length, 0);
    assert.equal(field('passkeys-section').open, false);
    assert.equal(field('workspace').hidden, true);
    assert.equal(field('devices').childNodes.length, 0);
  } finally {
    for (const [key, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else Reflect.deleteProperty(globalThis, key);
    }
  }
});
