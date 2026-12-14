import { assert, assertEquals } from "./assert.ts";
import {
  digest,
  grantCreationDigest,
  grantDigest,
  routeDigest,
} from "../dashboard/digest.js";
import {
  createGrant,
  createGrantListLoader,
  decideRoute,
  revokeGrant,
} from "../dashboard/grants.js";

Deno.test("dashboard command subject matches the Rust enrollment digest", async () => {
  const device = {
    id: "enr_00112233445566778899aabbccddeeff",
    devicePublicKey: "ffe215ec22161521602b0ce8c332b9ae2430c7a7f3da665fef78516706682adc",
    label: "laptop",
    verificationPhrase: "41c9-1be2-2393-71a8",
  };
  const expected = "2116e527361e3986031ea8fa7747cf1da9d0834eaac0c8523db67451c59dfde4";
  assertEquals(await digest(device), expected);
  assert(await digest({ ...device, label: "other" }) !== expected);
});

Deno.test("grant creation digest matches Rust canonical grant encoding", async () => {
  const grant = {
    scope: { protocol: "tcp", ports: { first: 8000, last: 8001 } },
    consent: "confirm",
    privateNetwork: false,
    persistent: false,
    maxLifetimeSeconds: 3600,
    quota: 1,
    expiresAt: 1800000000,
  };
  const expected = "91d70da14cea78779b5571ee34ad2733d03fd510db70175833b104f7ed6ad2dc";
  assertEquals(
    await grantCreationDigest("enr_00112233445566778899aabbccddeeff", grant),
    expected,
  );
  assert(
    await grantCreationDigest("enr_00112233445566778899aabbccddeeff", {
      ...grant,
      expiresAt: grant.expiresAt + 1,
    }) !== expected,
  );
});

Deno.test("grant flow binds passkey proof and write to active enrollment revision", async () => {
  const enrollment = {
    id: "enr_00112233445566778899aabbccddeeff",
    status: "active",
    revision: 7,
    label: "Studio laptop",
  };
  const grant = {
    scope: { protocol: "http", hostname: "app.example.com" },
    consent: "confirm",
    privateNetwork: false,
    persistent: false,
    maxLifetimeSeconds: 3600,
    quota: 1,
    expiresAt: 1800000000,
  };
  const subject = await grantCreationDigest(enrollment.id, grant);
  const calls: Array<{ path: string; body: Record<string, unknown> }> = [];
  let assertionCalls = 0;
  const request = (path: string, options: RequestInit) => {
    const body = JSON.parse(String(options.body));
    calls.push({ path, body });
    if (path.endsWith("/commands/challenges")) {
      return {
        scope: {
          purpose: "command",
          action: "grant.change",
          subject,
          expectedRevision: 7,
        },
        options: { verifier: "passkey", ceremony: "ceremony-1" },
      };
    }
    return { id: "grt_example" };
  };
  const result = await createGrant(enrollment, grant, {
    request,
    getAssertion(options: { ceremony: string }) {
      assertionCalls++;
      assertEquals(options.ceremony, "ceremony-1");
      return { credentialId: "synthetic" };
    },
  });
  assertEquals(result.id, "grt_example");
  assertEquals(assertionCalls, 1);
  assertEquals(calls.map((call) => call.path), [
    "/owner/commands/challenges",
    "/owner/enrollments/enr_00112233445566778899aabbccddeeff/grants",
  ]);
  assertEquals(calls[0].body, {
    verifier: "passkey",
    action: "grant.change",
    subject,
    expectedRevision: 7,
  });
  assertEquals(calls[1].body, {
    ...grant,
    authorization: {
      ceremony: "ceremony-1",
      verifier: "passkey",
      action: "grant.change",
      subject,
      expectedRevision: 7,
      assertion: { credentialId: "synthetic" },
    },
  });
});

Deno.test("grant flow refuses a mismatched challenge before passkey or write", async () => {
  const calls: string[] = [];
  let assertionCalls = 0;
  let refused = false;
  try {
    await createGrant({
      id: "enr_00112233445566778899aabbccddeeff",
      status: "active",
      revision: 3,
    }, {
      scope: { protocol: "udp", ports: { first: 7000, last: 7000 } },
      consent: "confirm",
      privateNetwork: false,
      persistent: false,
      maxLifetimeSeconds: 3600,
      quota: 1,
      expiresAt: 1800000000,
    }, {
      request(path: string) {
        calls.push(path);
        return {
          scope: {
            purpose: "command",
            action: "grant.change",
            subject: "wrong",
            expectedRevision: 3,
          },
          options: { verifier: "passkey" },
        };
      },
      getAssertion() {
        assertionCalls++;
        return {};
      },
    });
  } catch (error) {
    refused = error instanceof Error &&
      error.message.includes("Mismatched grant challenge");
  }
  assert(refused);
  assertEquals(calls, ["/owner/commands/challenges"]);
  assertEquals(assertionCalls, 0);
});

Deno.test("stored grant digest matches Rust revoke subject encoding", async () => {
  const grant = {
    id: "grt_ffeeddccbbaa99887766554433221100",
    enrollmentId: "enr_00112233445566778899aabbccddeeff",
    scope: { protocol: "tcp", ports: { first: 8000, last: 8001 } },
    consent: "confirm",
    privateNetwork: false,
    persistent: false,
    maxLifetimeSeconds: 3600,
    quota: 1,
    expiresAt: 1800000000,
  };
  assertEquals(
    await grantDigest(grant.enrollmentId, grant),
    "b1ebfce7765fca21fda241f1e53ebdbdc76bb89142abb189d935479c6cdc69ad",
  );
});

Deno.test("grant revocation recomputes subject and sends flat passkey proof", async () => {
  const enrollment = {
    id: "enr_00112233445566778899aabbccddeeff",
    status: "active",
    revision: 12,
  };
  const grant = {
    id: "grt_ffeeddccbbaa99887766554433221100",
    enrollmentId: enrollment.id,
    status: "active",
    scope: { protocol: "tcp", ports: { first: 8000, last: 8001 } },
    consent: "confirm",
    privateNetwork: false,
    persistent: false,
    maxLifetimeSeconds: 3600,
    quota: 1,
    expiresAt: 1800000000,
    digest: "b1ebfce7765fca21fda241f1e53ebdbdc76bb89142abb189d935479c6cdc69ad",
  };
  const calls: Array<{ path: string; body: Record<string, unknown> }> = [];
  const request = (path: string, options: RequestInit) => {
    calls.push({ path, body: JSON.parse(String(options.body)) });
    return path.endsWith("/commands/challenges")
      ? {
        scope: {
          purpose: "command",
          action: "grant.change",
          subject: grant.digest,
          expectedRevision: enrollment.revision,
        },
        options: { verifier: "passkey", ceremony: "revoke-ceremony" },
      }
      : { revision: 13 };
  };
  let assertionCalls = 0;
  const result = await revokeGrant(enrollment, grant, {
    request,
    getAssertion(options: { ceremony: string }) {
      assertionCalls++;
      assertEquals(options.ceremony, "revoke-ceremony");
      return { credentialId: "synthetic" };
    },
  });
  assertEquals(result.revision, 13);
  assertEquals(assertionCalls, 1);
  assertEquals(calls.map((call) => call.path), [
    "/owner/commands/challenges",
    "/owner/grants/grt_ffeeddccbbaa99887766554433221100/revoke",
  ]);
  assertEquals(calls[0].body, {
    verifier: "passkey",
    action: "grant.change",
    subject: grant.digest,
    expectedRevision: 12,
  });
  assertEquals(calls[1].body, {
    ceremony: "revoke-ceremony",
    verifier: "passkey",
    action: "grant.change",
    subject: grant.digest,
    expectedRevision: 12,
    assertion: { credentialId: "synthetic" },
  });
});

Deno.test("active grant loader discards stale selections and clears pending data", async () => {
  const pending = new Map<string, (value: unknown) => void>();
  const states: Array<{ enrollmentId: string; grants: unknown[]; loading: boolean }> =
    [];
  const loader = createGrantListLoader(
    (path: string) => new Promise((resolve) => pending.set(path, resolve)),
    (state: (typeof states)[number]) => states.push(state),
  );
  const a = loader.load("enr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
  const b = loader.load("enr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
  pending.get("/owner/enrollments/enr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/grants")!([]);
  await a;
  pending.get("/owner/enrollments/enr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/grants")!([
    {
      enrollmentId: "enr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      status: "active",
      id: "grt_1",
    },
  ]);
  await b;
  assertEquals(states.at(-1)?.enrollmentId, "enr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
  assertEquals(states.at(-1)?.grants.length, 1);

  const stale = loader.load("enr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
  loader.clear();
  pending.get("/owner/enrollments/enr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/grants")!([
    {
      enrollmentId: "enr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      status: "active",
      id: "grt_2",
    },
  ]);
  await stale;
  assertEquals(states.at(-1), {
    enrollmentId: "",
    grants: [],
    loading: false,
    error: "",
  });
});

Deno.test("dashboard serves external assets and renders untrusted values as text", async () => {
  const html = await Deno.readTextFile("dashboard/index.html");
  const js = await Deno.readTextFile("dashboard/app.js");
  assert(html.includes('src="/dashboard/app.js" type="module"'));
  assert(!/<script\s*>/i.test(html));
  assert(!/\.innerHTML\s*=/.test(js));
  assert(js.includes("n.textContent = value"));
});

Deno.test("grant form defaults to exact, temporary, loopback-only confirmed access", async () => {
  const html = await Deno.readTextFile("dashboard/index.html");
  assert(
    html.includes(
      'id="grant-protocol"><option value="http">HTTP hostname</option><option value="tcp">TCP port range</option><option value="udp">UDP port range</option>',
    ),
  );
  assert(
    html.includes(
      '<option value="confirm" selected>Confirm each route request</option>',
    ),
  );
  assert(html.includes('<option value="86400" selected>1 day</option>'));
  assert(html.includes('<option value="3600" selected>1 hour</option>'));
  assert(
    html.includes('id="grant-quota" type="number" min="1" max="64" value="1"'),
  );
  assert(!html.match(/id="grant-(?:private|persistent)"[^>]*checked/));
  assert(html.includes('id="grant-review" aria-live="polite"'));
});

Deno.test("dashboard exchanges the offline signature for a distinct registration ceremony", async () => {
  const elements = new Map<string, ReturnType<typeof element>>();
  function element() {
    return {
      value: "",
      disabled: false,
      textContent: "",
      hidden: false,
      checked: false,
      childNodes: [] as unknown[],
      append(...nodes: unknown[]) {
        this.childNodes.push(...nodes);
      },
      replaceChildren(...nodes: unknown[]) {
        this.childNodes = nodes;
      },
      click: async () => {},
      addEventListener(name: string, callback: () => Promise<void>) {
        if (name === "click") this.click = callback;
        if (name === "submit") this.onsubmit = callback;
      },
      querySelector: () => submit,
      reportValidity: () => true,
      onsubmit: async (_event: Event) => {},
    };
  }
  const submit = { disabled: true };
  function getElementById(id: string) {
    if (!elements.has(id)) elements.set(id, element());
    return elements.get(id)!;
  }
  const hostname = "bunny-hole.example.com";
  const calls: string[] = [];
  const bodies: unknown[] = [];
  const replies = [
    { ceremony: "offline" },
    {
      ceremony: "webauthn",
      rpId: hostname,
      userId: "AQ",
      challenge: "Ag",
      excludeCredentials: [],
    },
  ];
  const replacements = {
    document: { getElementById, createElement: element },
    Option: class {
      constructor(public label: string, public value: string) {}
    },
    location: { hostname },
    PublicKeyCredential: class {},
    navigator: {
      credentials: {
        get() {
          const data = new Uint8Array([6]);
          return {
            rawId: data,
            response: {
              clientDataJSON: data,
              authenticatorData: data,
              signature: data,
              userHandle: null,
            },
          };
        },
        create({ publicKey }: { publicKey: { challenge: Uint8Array } }) {
          assertEquals(publicKey.challenge, new Uint8Array([2]));
          return {
            rawId: new Uint8Array([3]),
            response: {
              clientDataJSON: new Uint8Array([4]),
              attestationObject: new Uint8Array([5]),
            },
          };
        },
      },
    },
    fetch(path: string, options: RequestInit) {
      calls.push(path);
      if (path.endsWith("/sign-in/resume")) {
        assertEquals(options.method, "POST");
        assertEquals(options.credentials, "same-origin");
        return Response.json({ error: { code: "unauthorized" } }, { status: 401 });
      }
      if (options.body) bodies.push(JSON.parse(String(options.body)));
      const authOptions = {
        ceremony: "signin",
        challenge: "AQ",
        rpId: hostname,
        allowCredentials: ["Aw"],
        verifier: "passkey",
      };
      if (path.endsWith("/sign-in/challenges")) return Response.json(authOptions);
      if (path.endsWith("/sign-in/finish")) {
        return new Response(null, {
          status: 204,
          headers: { "X-Bunny-Hole-CSRF": "test-csrf" },
        });
      }
      if (path.endsWith("/overview")) {
        return Response.json({
          reservations: [{
            hostname: "app.example.com",
            persistent: true,
            state: "offline",
          }],
          events: [{ event: "approved", at: 100 }],
        });
      }
      if (path.includes("/enrollments?")) {
        return Response.json({
          items: [{
            id: "enr_00112233445566778899aabbccddeeff",
            status: "active",
            label: "Laptop",
            revision: 1,
            createdAt: 100,
            verificationPhrase: "code",
          }],
        });
      }
      if (path.endsWith("/commands/challenges")) {
        return Response.json({
          options: authOptions,
          scope: { purpose: "command", ...JSON.parse(String(options.body)) },
        });
      }
      if (path.includes("/route-requests?")) {
        return Response.json({
          snapshot: "page",
          items: [sampleRoute],
          nextPageToken: null,
        });
      }
      if (path.endsWith("/grants")) {
        return Response.json(options.method === "POST" ? { id: "synthetic" } : []);
      }
      return replies.length
        ? Response.json(replies.shift())
        : new Response(null, { status: 204 });
    },
  };
  const saved = new Map<string, PropertyDescriptor | undefined>();
  try {
    for (const [key, value] of Object.entries(replacements)) {
      saved.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
      Object.defineProperty(globalThis, key, { configurable: true, value });
    }
    await import("../dashboard/app.js");
    assertEquals(calls.splice(0), ["/api/v1/owner/sign-in/resume"]);
    await getElementById("challenge-button").click();
    assert(!submit.disabled);
    const signature = getElementById("owner-signature");
    signature.value = "synthetic";
    await getElementById("registration-form").onsubmit(new Event("submit"));
    assertEquals(signature.value, "");
    assert(submit.disabled);
    assertEquals(
      calls,
      ["challenges", "options", "finish"].map((part) =>
        "/api/v1/owner/passkeys/" + part
      ),
    );
    assertEquals(bodies, [
      { ceremony: "offline", signature: "synthetic" },
      {
        ceremony: "webauthn",
        credentialId: "Aw",
        clientDataJSON: "BA",
        attestationObject: "BQ",
      },
    ]);
    assert(
      getElementById("notice").textContent.startsWith("Passkey registered"),
    );
    const field = getElementById;
    for (
      const [name, value] of Object.entries({
        protocol: "http",
        host: "app.example.com",
        consent: "confirm",
        expiry: "86400",
        "route-lifetime": "3600",
        quota: "1",
      })
    ) field("grant-" + name).value = value;
    await field("sign-in-button").click();
    assert(!field("workspace").hidden);
    assertEquals(field("devices").childNodes.length, 1);
    assertEquals(field("persistent-count").textContent, "1");
    assertEquals(field("activity").childNodes.length, 1);
    field("grant-device").value = "enr_00112233445566778899aabbccddeeff";
    await field("grant-form").onsubmit(new Event("submit"));
    assert(
      field("notice").textContent.includes("Grant created"),
      field("notice").textContent,
    );
    assert(
      calls.includes(
        "/api/v1/owner/enrollments/enr_00112233445566778899aabbccddeeff/grants",
      ),
    );
    assertEquals(field("request-list").childNodes.length, 1);
    const grantIndex = calls.findIndex((path) => path.endsWith("/grants"));
    const requestIndex = calls.findIndex((path) => path.includes("/route-requests?"));
    assert(grantIndex >= 0 && requestIndex > grantIndex);
    await field("sign-out").click();
    assertEquals(field("request-list").childNodes.length, 0);
    assert(field("workspace").hidden);
    assertEquals(field("devices").childNodes.length, 0);
  } finally {
    for (const [key, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else Reflect.deleteProperty(globalThis, key);
    }
  }
});

const sampleRoute = {
  id: "req_" + "01".repeat(16),
  enrollmentId: "enr_00112233445566778899aabbccddeeff",
  grantId: "grt_" + "03".repeat(16),
  public: { protocol: "tcp", port: 3100 },
  destination: { scheme: "tcp", address: "127.0.0.1", port: 22 },
  privateNetwork: false,
  persistent: false,
  lifetimeSeconds: 60,
  expiresAt: 1700000060,
  policyRevision: 2,
  status: "awaiting",
  confirmBy: 1700000020,
};
Deno.test("dashboard route decisions bind the reviewed ports, address, device and revision", async () => {
  const route = { ...sampleRoute, digest: await routeDigest(sampleRoute) };
  assertEquals(
    route.digest,
    "8f5a7b7a41bc5a3eb8c645084bc9ffb398b72aadcf0014b30e744f13d65773ef",
  );
  const device = { id: route.enrollmentId, revision: 7, status: "active" };
  for (const choice of ["confirm", "deny"]) {
    const paths: string[] = [];
    const deps = {
      request: (path: string, opts: { body: string }) => {
        paths.push(path);
        const data = JSON.parse(opts.body);
        assertEquals(data.subject, route.digest);
        assertEquals(data.expectedRevision, 7);
        assertEquals(data.action, "request." + choice);
        return {
          scope: { purpose: "command", ...data },
          options: { ceremony: "proof", verifier: "passkey" },
        };
      },
      getAssertion: () => ({}),
    };
    await decideRoute(device, route, choice, deps);
    assertEquals(paths, [
      "/owner/commands/challenges",
      "/owner/route-requests/" + route.id + "/" + choice,
    ]);
    for (
      const changed of [
        { destination: { ...route.destination, port: 23 } },
        { public: { ...route.public, port: 3101 } },
        { destination: { ...route.destination, address: "::1" } },
        { privateNetwork: true },
        { persistent: true },
        { enrollmentId: "enr_" + "02".repeat(16) },
      ]
    ) {
      let rejected = false;
      try {
        await decideRoute(device, { ...route, ...changed }, choice, deps);
      } catch {
        rejected = true;
      }
      assert(rejected);
    }
    assertEquals(paths.length, 2);
  }
});
