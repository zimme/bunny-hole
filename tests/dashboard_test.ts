import { assert, assertEquals } from "./assert.ts";
import { digest } from "../dashboard/digest.js";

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

Deno.test("dashboard serves external assets and renders untrusted values as text", async () => {
  const html = await Deno.readTextFile("dashboard/index.html");
  const js = await Deno.readTextFile("dashboard/app.js");
  assert(html.includes('src="/dashboard/app.js" type="module"'));
  assert(!/<script\s*>/i.test(html));
  assert(!/\.innerHTML\s*=/.test(js));
  assert(js.includes("n.textContent = value"));
});

Deno.test("dashboard exchanges the offline signature for a distinct registration ceremony", async () => {
  const elements = new Map<string, ReturnType<typeof element>>();
  function element() {
    return {
      value: "",
      disabled: false,
      textContent: "",
      click: async () => {},
      addEventListener(name: string, callback: () => Promise<void>) {
        if (name === "click") this.click = callback;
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
    document: { getElementById },
    location: { hostname },
    PublicKeyCredential: class {},
    navigator: {
      credentials: {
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
      if (options.body) bodies.push(JSON.parse(String(options.body)));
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
    assert(getElementById("notice").textContent.startsWith("Passkey registered"));
  } finally {
    for (const [key, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else Reflect.deleteProperty(globalThis, key);
    }
  }
});
