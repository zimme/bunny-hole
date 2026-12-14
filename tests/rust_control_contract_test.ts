import { parseDocument } from "npm:yaml@2.9.0";
import { assert, assertEquals } from "./assert.ts";

const source = await Deno.readTextFile(
  new URL("../docs/rfcs/control.openapi.yaml", import.meta.url),
);
const document = parseDocument(source);
assertEquals(document.errors, []);
const contract = document.toJS();

Deno.test("Rust management proposal resolves references and protects owner commands", () => {
  const operationIds = new Set<string>();
  JSON.stringify(contract, (key, value) => {
    if (key === "$ref") {
      assert(value.startsWith("#/"));
      let target = contract;
      for (const part of value.slice(2).split("/")) {
        assert(Object.hasOwn(target, part), value);
        target = target[part];
      }
    }
    if (key === "operationId") {
      assert(!operationIds.has(value), value);
      operationIds.add(value);
    }
    return value;
  });
  assert(operationIds.has("approveEnrollment"));
  assertEquals(contract.paths["/api/v1/owner/sign-in/resume"].post.security, [
    { OwnerCookie: [], ResumeCookie: [] },
  ]);
  for (const path of Object.keys(contract.paths)) {
    if (!path.startsWith("/api/v1/owner/")) continue;
    const signIn = path.startsWith("/api/v1/owner/sign-in/");
    for (const method of Object.keys(contract.paths[path])) {
      const op = contract.paths[path][method];
      if (!signIn) assertEquals(op.security, [{ OwnerCookie: [] }]);
      if (method === "get") continue;
      const parameters = op.parameters.map((p: { $ref: string }) => p.$ref);
      assert(parameters.includes("#/components/parameters/Origin"), path);
      if (!signIn) {
        assert(parameters.includes("#/components/parameters/CsrfToken"), path);
      }
    }
  }
});

Deno.test("synthetic enrollment verifies against its host and derives the same phrase", async () => {
  const examples = contract.components.examples;
  const fixture = examples.EnrollmentRequest;
  const { label, devicePublicKey, signature, issuedAt } = fixture.value;
  const host = Uint8Array.fromHex(fixture["x-host-public-key"]);
  const device = Uint8Array.fromHex(devicePublicKey);
  function field(text: string) {
    const bytes = new TextEncoder().encode(text);
    return [bytes.length >> 8, bytes.length & 255, ...bytes];
  }
  const time = new Uint8Array(8);
  new DataView(time.buffer).setBigUint64(0, BigInt(issuedAt));
  const message = new Uint8Array([
    ...field("bunny-hole/enrollment-request/v1"),
    ...host,
    ...device,
    ...field(label),
    ...time,
  ]);
  const key = await crypto.subtle.importKey("raw", device, "Ed25519", false, [
    "verify",
  ]);
  const check = () =>
    crypto.subtle.verify("Ed25519", key, Uint8Array.fromHex(signature), message);
  assert(await check());
  message[message.length - 1] ^= 1;
  assert(!await check());
  const digest = new Uint8Array(
    await crypto.subtle.digest(
      "SHA-256",
      new Uint8Array([
        ...field("bunny-hole/verification-phrase/v1"),
        ...host,
        ...device,
      ]),
    ),
  );
  const pending = examples.PendingEnrollment.value;
  assertEquals(pending.devicePublicKey, devicePublicKey);
  assertEquals(
    pending.verificationPhrase,
    digest.slice(0, 8).toHex().match(/..../g)?.join("-"),
  );
  assertEquals(pending.expiresAt - pending.createdAt, 900);
});
