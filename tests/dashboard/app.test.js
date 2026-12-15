import test from 'node:test';
import assert from 'node:assert/strict';

const sampleRoute = {
  id: `req_${'01'.repeat(16)}`,
  enrollmentId: 'enr_00112233445566778899aabbccddeeff',
  grantId: `grt_${'03'.repeat(16)}`,
  public: { protocol: 'tcp', port: 3100 },
  destination: { scheme: 'tcp', address: '127.0.0.1', port: 22 },
  privateNetwork: false, persistent: false, lifetimeSeconds: 60,
  expiresAt: 1700000060, policyRevision: 2, status: 'awaiting', confirmBy: 1700000020,
};

test('dashboard runs distinct passkey registration, sign-in, grant and sign-out flows', async () => {
  const elements = new Map();
  const submit = { disabled: true };
  function element() {
    const listeners = new Map();
    return {
      value: '', disabled: false, textContent: '', hidden: false, checked: false,
      open: true, childNodes: [], onsubmit: async () => {},
      append(...nodes) { this.childNodes.push(...nodes); },
      replaceChildren(...nodes) { this.childNodes = nodes; },
      addEventListener(name, callback) { listeners.set(name, callback); },
      async click() { await listeners.get('click')?.({ preventDefault() {} }); },
      querySelector() { return submit; }, reportValidity() { return true; },
      async submit() { const event = { preventDefault() {} }; await this.onsubmit(event); await listeners.get('submit')?.(event); },
    };
  }
  const getElementById = (id) => {
    if (!elements.has(id)) elements.set(id, element());
    return elements.get(id);
  };
  const hostname = 'bunny-hole.example.com';
  const calls = [];
  const bodies = [];
  const replies = [
    { ceremony: 'offline' },
    { ceremony: 'webauthn', rpId: hostname, userId: 'AQ', challenge: 'Ag', excludeCredentials: [] },
  ];
  const replacements = {
    document: { getElementById, createElement: element },
    Option: class { constructor(label, value) { this.label = label; this.value = value; } },
    location: { hostname }, PublicKeyCredential: class {},
    navigator: { credentials: {
      get() {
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
      if (path.endsWith('/sign-in/resume')) {
        assert.equal(options.method, 'POST');
        assert.equal(options.credentials, 'same-origin');
        return Response.json({ error: { code: 'unauthorized' } }, { status: 401 });
      }
      if (options.body) bodies.push(JSON.parse(String(options.body)));
      const authOptions = { ceremony: 'signin', challenge: 'AQ', rpId: hostname, allowCredentials: ['Aw'], verifier: 'passkey' };
      if (path.endsWith('/sign-in/challenges')) return Response.json(authOptions);
      if (path.endsWith('/sign-in/finish')) return new Response(null, { status: 204, headers: { 'X-Bunny-Hole-CSRF': 'test-csrf' } });
      if (path.endsWith('/overview')) return Response.json({ reservations: [{ hostname: 'app.example.com', persistent: true, state: 'offline', serving: false }, {hostname: 'api.example.com', persistent: false, state: 'ready', serving: true}, {hostname: 'stale.example.com', persistent: false, state: 'ready', serving: false }], events: [{ event: 'approved', at: 100 }] });
      if (path.includes('/enrollments?')) return Response.json({ items: [{ id: 'enr_00112233445566778899aabbccddeeff', status: 'active', label: 'Laptop', revision: 1, createdAt: 100, verificationPhrase: 'code' }] });
      if (path.endsWith('/commands/challenges')) return Response.json({ options: authOptions, scope: { purpose: 'command', ...JSON.parse(String(options.body)) } });
      if (path.includes('/route-requests?')) return Response.json({ snapshot: 'page', items: [sampleRoute], nextPageToken: null });
      if (path.endsWith('/grants')) return Response.json(options.method === 'POST' ? { id: 'synthetic' } : []);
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
    assert.equal(field('devices').childNodes.length, 1);
    assert.equal(field('persistent-count').textContent, '1');
    assert.equal(field('serving-count').textContent, '1');
    assert.equal(field('activity').childNodes.length, 1);
    field('grant-device').value = 'enr_00112233445566778899aabbccddeeff';
    await field('grant-form').submit();
    assert.match(field('notice').textContent, /Grant created/);
    assert.ok(calls.includes('/api/v1/owner/enrollments/enr_00112233445566778899aabbccddeeff/grants'));
    assert.equal(field('request-list').childNodes.length, 1);
    const grantIndex = calls.findIndex((path) => path.endsWith('/grants'));
    const requestIndex = calls.findIndex((path) => path.includes('/route-requests?'));
    assert.ok(grantIndex >= 0 && requestIndex > grantIndex);
    await field('sign-out').click();
    assert.equal(field('request-list').childNodes.length, 0);
    assert.equal(field('workspace').hidden, true);
    assert.equal(field('devices').childNodes.length, 0);
  } finally {
    for (const [key, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else Reflect.deleteProperty(globalThis, key);
    }
  }
});
