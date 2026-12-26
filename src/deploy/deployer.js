// Carrothole pull-based GitOps reconciler for Bunny Edge Scripting.
// Receives signed GitHub tag/release webhooks, fetches carrothole.json at the exact
// tag, validates all security invariants, and converges the pinned Bunny resources.
//
// Plain environment variables:
//   CARROTHOLE_REPO        (owner/repo)
//   CARROTHOLE_TAG_PREFIX  (optional custom prefix; defaults to CalVer or SemVer tags)
//   CARROTHOLE_APP_ID      (Magic Containers app ID)
//   CARROTHOLE_MGMT_PZ_ID  (management Pull Zone ID)
//   CARROTHOLE_APP_PZ_ID   (application Pull Zone ID)
//   CARROTHOLE_DNS_ZONE_ID (optional Bunny DNS zone ID)
//
// Encrypted write-only secrets:
//   BUNNY_API_KEY          (resource-pinned scoped Bunny API key)
//   GITHUB_WEBHOOK_SECRET  (HMAC-SHA256 webhook secret)
//   GITHUB_READ_TOKEN      (optional fine-grained contents:read PAT for private repos)

import * as BunnySDK from "@bunny.net/edgescript-sdk";
import process from "node:process";

const BUNNY_API = "https://api.bunny.net";
const DNS_TYPE_CNAME = 2;
const DNS_TTL = 60;
const RESERVED_WORKER_LABELS = new Set(["carrothole", "quic", "www", "mail"]);

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function isDnsLabel(label) {
  return (
    label.length >= 1 &&
    label.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
  );
}

function isFqdn(name) {
  if (typeof name !== "string" || name.length > 253) return false;
  const parts = name.split(".");
  if (parts.length < 2) return false;
  if (!parts.every(isDnsLabel)) return false;
  return !/^[0-9]+$/.test(parts[parts.length - 1]);
}

function isHex64(value) {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

function isVersionForChannel(version, channel) {
  if (typeof version !== "string") return false;
  if (channel === "stable") return /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.0$/.test(version);
  if (channel === "rc") return /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.0-rc\.[1-9][0-9]*$/.test(version);
  return false;
}

export function validateManifest(manifest) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new Error("carrothole.json must be a JSON object");
  }
  const allowedKeys = new Set([
    "domain",
    "region",
    "version",
    "image_digest",
    "owner_public_key",
    "channel",
    "application_hostnames",
    "manage_dns",
    "volume_size_gb",
    "application_name",
    "image_namespace",
    "image_name",
    "provisioning",
    "gitops",
  ]);
  for (const key of Object.keys(manifest)) {
    if (!allowedKeys.has(key)) throw new Error(`unknown manifest field: ${key}`);
  }
  const channel = manifest.channel ?? "stable";
  if (!isFqdn(manifest.domain) || manifest.domain.startsWith("carrothole.")) {
    throw new Error("invalid domain");
  }
  if (typeof manifest.region !== "string" || !/^[A-Z]{2,4}$/.test(manifest.region)) {
    throw new Error("invalid region");
  }
  if (!isVersionForChannel(manifest.version, channel)) {
    throw new Error("version does not match channel");
  }
  if (typeof manifest.image_digest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(manifest.image_digest)) {
    throw new Error("invalid image_digest");
  }
  if (!isHex64(manifest.owner_public_key)) {
    throw new Error("invalid owner_public_key");
  }
  const volumeSize = manifest.volume_size_gb ?? 1;
  if (!Number.isInteger(volumeSize) || volumeSize < 1 || volumeSize > 100) {
    throw new Error("invalid volume_size_gb");
  }
  const manageDns = manifest.manage_dns ?? true;
  if (typeof manageDns !== "boolean") throw new Error("invalid manage_dns");
  const mgmtHost = `carrothole.${manifest.domain}`;
  const seen = new Set([mgmtHost]);
  const appHosts = manifest.application_hostnames ?? [];
  if (!Array.isArray(appHosts)) throw new Error("invalid application_hostnames");
  for (const host of appHosts) {
    if (!isFqdn(host) || seen.has(host)) throw new Error(`invalid or duplicate hostname: ${host}`);
    if (manageDns && host !== manifest.domain && !host.endsWith(`.${manifest.domain}`)) {
      throw new Error(`hostname outside managed domain: ${host}`);
    }
    seen.add(host);
  }
  const prov = manifest.provisioning ?? { mode: "reviewed" };
  const mode = prov.mode ?? "reviewed";
  if (mode === "integrated" && !manageDns) {
    throw new Error("integrated provisioning requires manage_dns=true");
  }
  if (mode === "worker") {
    const zone = prov.worker_dns_zone_domain;
    const key = prov.provision_public_key;
    const suffix = `.${manifest.domain}`;
    if (!isHex64(key) || typeof zone !== "string" || !zone.endsWith(suffix)) {
      throw new Error("invalid worker provisioning config");
    }
    const label = zone.slice(0, -suffix.length);
    if (!isFqdn(zone) || label.includes(".") || RESERVED_WORKER_LABELS.has(label)) {
      throw new Error("invalid worker_dns_zone_domain");
    }
  }
  return {
    ...manifest,
    channel,
    manage_dns: manageDns,
    volume_size_gb: volumeSize,
    application_hostnames: appHosts,
    image_namespace: manifest.image_namespace ?? "zimme",
    image_name: manifest.image_name ?? "carrothole-host",
    application_name:
      manifest.application_name ?? `carrothole-${manifest.domain.replaceAll(".", "-")}`,
    provisioning: { ...prov, mode },
    management_hostname: mgmtHost,
  };
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function verifySignature(rawBody, signatureHeader, secret) {
  if (!secret || typeof signatureHeader !== "string" || !signatureHeader.startsWith("sha256=")) {
    return false;
  }
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(rawBody));
  const hex = Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, "0")).join("");
  return timingSafeEqualHex(hex, signatureHeader.slice("sha256=".length));
}

const SEMVER_TAG =
  /^v?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const CALVER_TAG =
  /^v?20[0-9]{2}[.-](?:0?[1-9]|1[0-2])(?:[.-](?:0?[1-9]|[12][0-9]|3[01]))?(?:[.-][0-9A-Za-z-]+)?$/;

export function isVersionTag(tag) {
  return typeof tag === "string" && (SEMVER_TAG.test(tag) || CALVER_TAG.test(tag));
}

function extractDeployTag(event, payload, tagPrefix) {
  let tag = null;
  if (event === "push") {
    if (payload?.deleted === true) return null;
    if (typeof payload?.ref === "string" && payload.ref.startsWith("refs/tags/")) {
      tag = payload.ref.slice("refs/tags/".length);
    }
  } else if (event === "release" && payload?.action === "published") {
    if (typeof payload?.release?.tag_name === "string") {
      tag = payload.release.tag_name;
    }
  }
  if (typeof tag !== "string" || !tag) return null;
  if (typeof tagPrefix === "string" && tagPrefix.length > 0) {
    return tag.startsWith(tagPrefix) ? tag : null;
  }
  return isVersionTag(tag) ? tag : null;
}

async function bunnyApi(fetchImpl, apiKey, method, path, body) {
  const headers = {
    AccessKey: apiKey,
    Accept: "application/json",
  };
  const init = { method, headers, signal: AbortSignal.timeout(8000) };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const res = await fetchImpl(`${BUNNY_API}${path}`, init);
  if (!res.ok) {
    throw new Error(`Bunny API ${method} ${path} failed (HTTP ${res.status})`);
  }
  const text = await res.text();
  return text.trim() ? JSON.parse(text) : null;
}

function systemCdnHostname(pz) {
  for (const h of pz?.Hostnames ?? []) {
    if ((h.IsSystemHostname || h.IsManagedHostname) && h.Value) return h.Value;
  }
  return null;
}

function hasHostname(pz, hostname) {
  return (pz?.Hostnames ?? []).some((h) => h.Value?.toLowerCase() === hostname.toLowerCase());
}

function relativeDnsName(domain, hostname) {
  if (hostname.toLowerCase() === domain.toLowerCase()) return "";
  const suffix = `.${domain}`;
  return hostname.endsWith(suffix) ? hostname.slice(0, -suffix.length) : hostname;
}

function buildEnv(manifest, appPzId, dnsZoneId, appCdn) {
  const pairs = [
    ["CARROTHOLE_APPLICATION_LISTEN", "0.0.0.0:8081"],
    ["CARROTHOLE_DOMAIN", manifest.domain],
    ["CARROTHOLE_MANAGEMENT_LISTEN", "0.0.0.0:8080"],
    ["CARROTHOLE_OWNER_PUBLIC_KEY", manifest.owner_public_key],
    ["CARROTHOLE_PUBLIC_HTTP", "true"],
    ["CARROTHOLE_QUIC_AUTHORITY", `${manifest.management_hostname}:7443`],
    ["CARROTHOLE_QUIC_EPHEMERAL", "true"],
    ["CARROTHOLE_QUIC_LISTEN", "127.0.0.1:7443"],
    ["CARROTHOLE_STATE_DIR", "/data/state"],
  ];
  if (manifest.provisioning.mode === "integrated") {
    pairs.push(["CARROTHOLE_PROVISION_API_KEY_FILE", "/data/provision-api-key"]);
    if (appCdn) pairs.push(["CARROTHOLE_PROVISION_DNS_TARGET", appCdn]);
    if (dnsZoneId) pairs.push(["CARROTHOLE_PROVISION_DNS_ZONE_ID", String(dnsZoneId)]);
    pairs.push(["CARROTHOLE_PROVISION_PULL_ZONE_ID", String(appPzId)]);
    pairs.push(["CARROTHOLE_TRUSTED_HTTP_ZONE", manifest.domain]);
  } else if (manifest.provisioning.mode === "worker") {
    pairs.push(["CARROTHOLE_PROVISION_PUBLIC_KEY", manifest.provisioning.provision_public_key]);
    pairs.push(["CARROTHOLE_TRUSTED_HTTP_ZONE", manifest.provisioning.worker_dns_zone_domain]);
  }
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return pairs.map(([name, value]) => ({ name, value }));
}

function pullzonePolicy(websockets) {
  return {
    EnableWebSockets: websockets,
    AddHostHeader: true,
    EnableTLS1: false,
    EnableTLS1_1: false,
    OriginRetries: 0,
    OriginRetryConnectionTimeout: false,
    OriginRetry5XXResponses: false,
    OriginRetryResponseTimeout: false,
    CacheControlMaxAgeOverride: 0,
    CacheControlPublicMaxAgeOverride: 0,
    EnableSmartCache: false,
    CacheErrorResponses: false,
    EnableCacheSlice: false,
    IgnoreQueryStrings: false,
  };
}

async function fetchManifest(fetchImpl, repo, tag, token) {
  const url = `https://api.github.com/repos/${repo}/contents/carrothole.json?ref=${encodeURIComponent(tag)}`;
  const headers = {
    Accept: "application/vnd.github.raw+json",
    "User-Agent": "carrothole-deployer",
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetchImpl(url, { headers, signal: AbortSignal.timeout(5000) });
  if (!res.ok) throw new Error(`failed to fetch carrothole.json at ${tag} (HTTP ${res.status})`);
  return JSON.parse(await res.text());
}

async function reconcile(fetchImpl, env, manifest) {
  const apiKey = env.BUNNY_API_KEY;
  const appId = env.CARROTHOLE_APP_ID;
  const mgmtPzId = Number(env.CARROTHOLE_MGMT_PZ_ID);
  const appPzId = Number(env.CARROTHOLE_APP_PZ_ID);
  const dnsZoneId = env.CARROTHOLE_DNS_ZONE_ID ? Number(env.CARROTHOLE_DNS_ZONE_ID) : null;
  if (!apiKey || !appId || !mgmtPzId || !appPzId) {
    throw new Error("deployer environment is incomplete");
  }

  const actions = [];
  const [app, mgmtPz, appPz] = await Promise.all([
    bunnyApi(fetchImpl, apiKey, "GET", `/mc/apps/${appId}`),
    bunnyApi(fetchImpl, apiKey, "GET", `/pullzone/${mgmtPzId}`),
    bunnyApi(fetchImpl, apiKey, "GET", `/pullzone/${appPzId}`),
  ]);
  const appCdn = systemCdnHostname(appPz);
  const mgmtCdn = systemCdnHostname(mgmtPz);
  const envVars = buildEnv(manifest, appPzId, dnsZoneId, appCdn);
  const registryId = app?.containerTemplates?.[0]?.imageRegistryId ?? "1156";
  const packageId = app?.containerTemplates?.[0]?.packageId ?? "d2c1b95e-65e7-42a3-adb3-d27d9d1a4f72";
  const containerId = app?.containerTemplates?.[0]?.id;

  const container = {
    name: "host",
    packageId,
    imageNamespace: manifest.image_namespace,
    imageName: manifest.image_name,
    imageTag: manifest.version,
    imageDigest: manifest.image_digest,
    imageRegistryId: String(registryId),
    imagePullPolicy: "Always",
    entryPoint: { command: "", arguments: "", workingDirectory: "" },
    environmentVariables: envVars,
    endpoints: [
      {
        displayName: "application",
        cdn: { isSslEnabled: false, stickySessions: null, portMappings: [{ containerPort: 8081 }] },
      },
      {
        displayName: "management",
        cdn: { isSslEnabled: false, stickySessions: null, portMappings: [{ containerPort: 8080 }] },
      },
    ],
    probes: {
      liveness: { initialDelaySeconds: 10, periodSeconds: 10, timeoutSeconds: 3, failureThreshold: 3, successThreshold: 1, httpGet: { request: { path: "/healthz", portNumber: 8080 }, response: { expectedStatusCode: "OK" } } },
      readiness: { initialDelaySeconds: 2, periodSeconds: 5, timeoutSeconds: 3, failureThreshold: 3, successThreshold: 1, httpGet: { request: { path: "/healthz", portNumber: 8080 }, response: { expectedStatusCode: "OK" } } },
      startup: { initialDelaySeconds: 2, periodSeconds: 5, timeoutSeconds: 3, failureThreshold: 30, successThreshold: 1, httpGet: { request: { path: "/healthz", portNumber: 8080 }, response: { expectedStatusCode: "OK" } } },
    },
    volumeMounts: [{ name: "state", mountPath: "/data" }],
  };
  if (containerId) container.id = containerId;

  const desiredApp = {
    id: appId,
    name: manifest.application_name,
    runtimeType: "Shared",
    autoScaling: { min: 1, max: 1 },
    regionSettings: {
      allowedRegionIds: [manifest.region],
      requiredRegionIds: [manifest.region],
      maxAllowedRegions: 1,
    },
    volumes: [{ name: "state", size: manifest.volume_size_gb }],
    containerTemplates: [container],
  };

  await bunnyApi(fetchImpl, apiKey, "PUT", `/mc/apps/${appId}`, desiredApp);
  actions.push(`updated mc_app ${appId} to ${manifest.version}`);

  await bunnyApi(fetchImpl, apiKey, "POST", `/pullzone/${mgmtPzId}`, pullzonePolicy(true));
  await bunnyApi(fetchImpl, apiKey, "POST", `/pullzone/${appPzId}`, pullzonePolicy(false));
  actions.push("hardened management and application pull zones");

  const dnsZone =
    manifest.manage_dns && dnsZoneId
      ? await bunnyApi(fetchImpl, apiKey, "GET", `/dnszone/${dnsZoneId}`)
      : null;

  for (const [pzId, pz, cdn, hosts] of [
    [mgmtPzId, mgmtPz, mgmtCdn, [manifest.management_hostname]],
    [appPzId, appPz, appCdn, manifest.application_hostnames],
  ]) {
    for (const host of hosts) {
      if (!hasHostname(pz, host)) {
        await bunnyApi(fetchImpl, apiKey, "POST", `/pullzone/${pzId}/addHostname`, { Hostname: host });
        actions.push(`added hostname ${host}`);
      }
      if (dnsZone && cdn) {
        const rel = relativeDnsName(manifest.domain, host);
        const existing = (dnsZone.Records ?? []).find(
          (r) => (r.Name ?? "").toLowerCase() === rel.toLowerCase(),
        );
        const recBody = {
          Name: rel,
          Type: DNS_TYPE_CNAME,
          Value: cdn,
          Ttl: DNS_TTL,
          Accelerated: false,
          Disabled: false,
          AutoSslIssuance: false,
          Comment: "carrothole-managed",
        };
        if (!existing) {
          await bunnyApi(fetchImpl, apiKey, "PUT", `/dnszone/${dnsZoneId}/records`, recBody);
          actions.push(`created dns ${host}`);
        } else if (existing.Type !== DNS_TYPE_CNAME || existing.Value?.toLowerCase() !== cdn.toLowerCase()) {
          await bunnyApi(fetchImpl, apiKey, "POST", `/dnszone/${dnsZoneId}/records/${existing.Id}`, recBody);
          actions.push(`updated dns ${host}`);
        }
      }
      const entry = (pz?.Hostnames ?? []).find((h) => h.Value?.toLowerCase() === host.toLowerCase());
      if (!entry?.HasCertificate) {
        try {
          const res = await fetchImpl(
            `${BUNNY_API}/pullzone/loadFreeCertificate?hostname=${encodeURIComponent(host)}`,
            {
              headers: { AccessKey: apiKey },
              signal: AbortSignal.timeout(25000),
            },
          );
          if (res.ok) {
            await bunnyApi(fetchImpl, apiKey, "POST", `/pullzone/${pzId}/setForceSSL`, {
              Hostname: host,
              ForceSSL: true,
            });
            actions.push(`issued tls and enabled ForceSSL for ${host}`);
          } else {
            actions.push(`tls pending ${host} (HTTP ${res.status})`);
          }
        } catch {
          actions.push(`tls pending ${host}`);
        }
      } else if (!entry?.ForceSSL) {
        await bunnyApi(fetchImpl, apiKey, "POST", `/pullzone/${pzId}/setForceSSL`, {
          Hostname: host,
          ForceSSL: true,
        });
        actions.push(`enabled ForceSSL for ${host}`);
      }
    }
  }
  return actions;
}

export async function handleRequest(request, env, fetchImpl = fetch) {
  const url = new URL(request.url);
  if (request.method === "GET" && url.pathname === "/healthz") {
    return jsonResponse(200, { ok: true });
  }
  if (request.method !== "POST" || url.pathname !== "/webhook") {
    return jsonResponse(404, { ok: false, error: "not found" });
  }
  const rawBody = await request.text();
  const sig = request.headers.get("x-hub-signature-256");
  const valid = await verifySignature(rawBody, sig, env.GITHUB_WEBHOOK_SECRET);
  if (!valid) {
    return jsonResponse(401, { ok: false, error: "invalid signature" });
  }
  let payload;
  try {
    payload = JSON.parse(rawBody);
  } catch {
    return jsonResponse(400, { ok: false, error: "invalid json" });
  }
  const expectedRepo = env.CARROTHOLE_REPO;
  if (!expectedRepo || payload?.repository?.full_name !== expectedRepo) {
    return jsonResponse(403, { ok: false, error: "repository mismatch" });
  }
  const event = request.headers.get("x-github-event") ?? "";
  const tagPrefix = env.CARROTHOLE_TAG_PREFIX || "";
  const tag = extractDeployTag(event, payload, tagPrefix);
  if (!tag) {
    return jsonResponse(200, { ok: true, ignored: true });
  }
  try {
    const rawManifest = await fetchManifest(fetchImpl, expectedRepo, tag, env.GITHUB_READ_TOKEN);
    const manifest = validateManifest(rawManifest);
    const actions = await reconcile(fetchImpl, env, manifest);
    return jsonResponse(200, {
      ok: true,
      tag,
      version: manifest.version,
      actions,
    });
  } catch (err) {
    return jsonResponse(500, {
      ok: false,
      error: err instanceof Error ? err.message : "reconciliation failed",
    });
  }
}

if (typeof BunnySDK?.net?.http?.serve === "function") {
  BunnySDK.net.http.serve(async (request) => handleRequest(request, process.env, fetch));
}
