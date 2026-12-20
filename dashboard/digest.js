/** @param {string} value */
function hexBytes(value) {
  if (!/^(?:[0-9a-f]{2})+$/.test(value)) throw Error("Invalid hexadecimal value.");
  const result = new Uint8Array(value.length / 2);
  for (let i = 0; i < result.length; i++) {
    result[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
  }
  return result;
}

/**
 * @param {import('./types').Enrollment} e
 */
export async function digest(e) {
  if (!/^[0-9a-f]{3968}$/.test(e.devicePublicKey)) throw Error("Invalid device public key.");
  const te = new TextEncoder(),
    fields = [
      idBytes(e.id, "enr_"),
      hexBytes(e.devicePublicKey),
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

/** @param {string} value */
const bytes = (value) => new TextEncoder().encode(value);
/**
 * @param {Uint8Array[]} out
 * @param {Uint8Array} value
 */
function pushBytes(out, value) {
  const size = new Uint8Array(2);
  new DataView(size.buffer).setUint16(0, value.length);
  out.push(size, value);
}
/**
 * @param {number} value
 * @param {4 | 8} size
 */
function integer(value, size) {
  const bytes = new Uint8Array(size);
  const view = new DataView(bytes.buffer);
  if (size === 4) view.setUint32(0, value);
  else view.setBigUint64(0, BigInt(value));
  return bytes;
}
/**
 * @param {string} kind
 * @param {Uint8Array} canonical
 */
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

/**
 * @param {string} value
 * @param {string} prefix
 */
function idBytes(value, prefix) {
  if (!new RegExp(`^${prefix}[0-9a-f]{32}$`).test(value)) {
    throw Error("Invalid grant identifier.");
  }
  return hexBytes(value.slice(prefix.length));
}
/**
 * @param {import('./types').GrantTerms} grant
 */
function grantFields(grant) {
  const scope = grant.scope;
  const fields = [bytes(scope.protocol)];
  if (scope.protocol === "http") {
    fields.push(bytes(scope.hostname));
  } else if (scope.protocol === "http-dynamic") {
    fields.push(bytes(scope.zone));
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
/**
 * @param {string} kind
 * @param {Uint8Array[]} fields
 */
async function digestFields(kind, fields) {
  /** @type {Uint8Array[]} */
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
/**
 * @param {string} enrollmentId
 * @param {import('./types').GrantTerms} grant
 */
export async function grantCreationDigest(enrollmentId, grant) {
  return await digestFields("grant-create", [
    idBytes(enrollmentId, "enr_"),
    ...grantFields(grant),
  ]);
}

// Each digest contributes exactly 32 raw bytes in the approved order.
/**
 * @param {import('./types').Enrollment} enrollment
 * @param {import('./types').GrantSpec[]} grants
 * @param {boolean} [extendAccess]
 * @param {import('./types').TrustedHttp} [trustedHttp]
 */
export async function enrollmentApprovalDigest(enrollment, grants, extendAccess = false, trustedHttp = undefined) {
  const enrollmentHash = await digest(enrollment);
  if (!grants.length && !trustedHttp) return enrollmentHash;
  const grantHashes = await Promise.all(grants.map((grant) =>
    grantCreationDigest(enrollment.id, grant)
  ));
  const canonical = hexBytes([enrollmentHash, ...grantHashes].join(""));
  const base = !extendAccess && !grants.length ? enrollmentHash
    : await objectDigest(extendAccess ? "enrollment-access-extension" : "enrollment-grants", canonical);
  if (!trustedHttp) return base;
  const {zone, expiresAt, maxLifetimeSeconds, quota} = trustedHttp;
  const dynamic = await grantCreationDigest(enrollment.id, {
    scope: {protocol: "http-dynamic", zone}, consent: "automatic",
    privateNetwork: false, persistent: false, expiresAt, maxLifetimeSeconds, quota,
  });
  return await objectDigest(extendAccess ? "enrollment-trusted-http-extension" : "enrollment-trusted-http",
    hexBytes(base + dynamic));
}

// Matches the stored grant_digest used to authorize revoke-grant commands.
/**
 * @param {string} enrollmentId
 * @param {import('./types').Grant} grant
 */
export async function grantDigest(enrollmentId, grant) {
  return await digestFields("grant", [
    idBytes(grant.id, "grt_"),
    idBytes(enrollmentId, "enr_"),
    ...grantFields(grant),
  ]);
}

/**
 * @param {string} ip
 */
function addressBytes(ip) {
  if (!ip.includes(":")) {
    const octets = ip.split(".");
    if (
      octets.length !== 4 ||
      octets.some((n) =>
        !/^\d{1,3}$/.test(n) || Number(n) > 255 || String(Number(n)) !== n
      )
    ) throw Error("Invalid IPv4 address.");
    return Uint8Array.from(octets, Number);
  }
  if (
    !/^[a-f0-9:]+$/.test(ip) ||
    new URL("http://[" + ip + "]/").hostname !== "[" + ip + "]"
  ) throw Error("Invalid IPv6 address.");
  const [left, right] = ip.split("::");
  const a = left ? left.split(":") : [], b = right ? right.split(":") : [];
  const words = [...a, ...Array(8 - a.length - b.length).fill("0"), ...b];
  return Uint8Array.from(
    words.flatMap((w) => [parseInt(w, 16) >> 8, parseInt(w, 16) & 255]),
  );
}

/**
 * @param {import('./types').Route} r
 */
export async function routeDigest(r) {
  /** @param {number} n */
  const port = (n) => {
    if (!Number.isInteger(n) || n < 1 || n > 65535) throw Error("Invalid route port.");
    return Uint8Array.of(n >> 8, n & 255);
  };
  const d = r.destination, p = r.public;
  if (
    !["http", "tcp", "udp"].includes(p.protocol) ||
    (p.protocol === "http"
      ? !["http", "https"].includes(d.scheme)
      : p.protocol !== d.scheme) ||
    typeof r.privateNetwork !== "boolean" || typeof r.persistent !== "boolean" ||
    ![r.lifetimeSeconds, r.expiresAt, r.policyRevision].every((n) =>
      Number.isSafeInteger(n) && n >= 0
    )
  ) throw Error("Invalid route terms.");
  const tls = d.scheme === "https";
  const { trustRootSha256 = "", serverName = "" } = d;
  if (tls && (!/^[a-f0-9]{64}$/.test(trustRootSha256) || !serverName)) {
    throw Error("Invalid TLS destination.");
  }
  const fields = [
    idBytes(r.id, "req_"),
    idBytes(r.enrollmentId, "enr_"),
    idBytes(r.grantId, "grt_"),
    bytes(p.protocol),
    p.protocol === "http" ? bytes(p.hostname) : port(p.port),
    bytes(d.scheme),
    addressBytes(d.address),
    port(d.port),
    bytes(tls ? serverName : ""),
    tls
      ? hexBytes(trustRootSha256)
      : new Uint8Array(),
    Uint8Array.of(Number(r.privateNetwork), Number(r.persistent)),
    integer(r.lifetimeSeconds, 8),
    integer(r.expiresAt, 8),
    integer(r.policyRevision, 8),
  ];
  /** @type {Uint8Array[]} */
  const parts = [];
  for (const field of fields) pushBytes(parts, field);
  return await objectDigest(
    "route-request",
    Uint8Array.from(parts.flatMap((x) => [...x])),
  );
}
