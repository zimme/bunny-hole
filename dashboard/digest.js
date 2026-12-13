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
  const n = parts.reduce((a, b) => a + b.length, 0), canonical = new Uint8Array(n);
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
