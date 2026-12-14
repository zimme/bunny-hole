export async function digest(e) {
  const te = new TextEncoder(),
    fields = [
      Uint8Array.from(e.id.slice(4).match(/../g), (x) => parseInt(x, 16)),
      Uint8Array.from(e.devicePublicKey.match(/../g), (x) => parseInt(x, 16)),
      te.encode(e.label),
      te.encode(e.verificationPhrase),
    ],
    parts = [];
  for (const f of fields) {
    const l = new Uint8Array(2);
    new DataView(l.buffer).setUint16(0, f.length);
    parts.push(l, f);
  }
  const n = parts.reduce((a, b) => a + b.length, 0),
    canonical = new Uint8Array(n);
  let p = 0;
  for (const x of parts) {
    canonical.set(x, p);
    p += x.length;
  }
  const tag = te.encode("bunny-hole/owner-object/v1"),
    kind = te.encode("enrollment"),
    all = new Uint8Array(4 + tag.length + 4 + kind.length + 8 + n),
    v = new DataView(all.buffer);
  p = 0;
  v.setUint32(p, tag.length);
  p += 4;
  all.set(tag, p);
  p += tag.length;
  v.setUint32(p, kind.length);
  p += 4;
  all.set(kind, p);
  p += kind.length;
  v.setBigUint64(p, BigInt(n));
  p += 8;
  all.set(canonical, p);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", all));
  return [...hash].map((x) => x.toString(16).padStart(2, "0")).join("");
}

const bytes = (value) => new TextEncoder().encode(value);
function pushBytes(out, value) {
  const size = new Uint8Array(2);
  new DataView(size.buffer).setUint16(0, value.length);
  out.push(size, value);
}
function integer(value, size) {
  const bytes = new Uint8Array(size);
  const view = new DataView(bytes.buffer);
  if (size === 4) view.setUint32(0, value);
  else view.setBigUint64(0, BigInt(value));
  return bytes;
}
async function objectDigest(kind, canonical) {
  const tag = bytes("bunny-hole/owner-object/v1"), label = bytes(kind);
  const prefix = new Uint8Array(4 + tag.length + 4 + label.length + 8);
  const view = new DataView(prefix.buffer);
  let offset = 0;
  view.setUint32(offset, tag.length);
  offset += 4;
  prefix.set(tag, offset);
  offset += tag.length;
  view.setUint32(offset, label.length);
  offset += 4;
  prefix.set(label, offset);
  offset += label.length;
  view.setBigUint64(offset, BigInt(canonical.length));
  const all = new Uint8Array(prefix.length + canonical.length);
  all.set(prefix);
  all.set(canonical, prefix.length);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", all));
  return [...hash].map((x) => x.toString(16).padStart(2, "0")).join("");
}

function idBytes(value, prefix) {
  if (!new RegExp(`^${prefix}[0-9a-f]{32}$`).test(value)) {
    throw Error("Invalid grant identifier.");
  }
  return Uint8Array.from(
    value.slice(prefix.length).match(/../g),
    (x) => Number.parseInt(x, 16),
  );
}
function grantFields(grant) {
  const scope = grant.scope;
  const fields = [bytes(scope.protocol)];
  if (scope.protocol === "http") {
    fields.push(bytes(scope.hostname));
  } else if (scope.protocol === "tcp" || scope.protocol === "udp") {
    const ports = new Uint8Array(4);
    const view = new DataView(ports.buffer);
    view.setUint16(0, scope.ports.first);
    view.setUint16(2, scope.ports.last);
    fields.push(ports);
  } else {
    throw Error("Unsupported grant protocol.");
  }
  fields.push(bytes(grant.consent));
  fields.push(Uint8Array.of(
    Number(grant.privateNetwork),
    Number(grant.persistent),
  ));
  fields.push(integer(grant.maxLifetimeSeconds, 8));
  fields.push(integer(grant.quota, 4));
  fields.push(integer(grant.expiresAt, 8));
  return fields;
}
async function digestFields(kind, fields) {
  const parts = [];
  for (const field of fields) pushBytes(parts, field);
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const canonical = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    canonical.set(part, offset);
    offset += part.length;
  }
  return await objectDigest(kind, canonical);
}

// Matches GrantSpec::creation_digest and ObjectDigest::of in src/policy/mod.rs.
export async function grantCreationDigest(enrollmentId, grant) {
  return await digestFields("grant-create", [
    idBytes(enrollmentId, "enr_"),
    ...grantFields(grant),
  ]);
}

// Matches the stored grant_digest used to authorize revoke-grant commands.
export async function grantDigest(enrollmentId, grant) {
  return await digestFields("grant", [
    idBytes(grant.id, "grt_"),
    idBytes(enrollmentId, "enr_"),
    ...grantFields(grant),
  ]);
}
