import {
  approveEnrollment,
  createGrant,
  createGrantListLoader,
  decideRoute,
  removePasskey,
  requestAddPasskeyOptions,
  revokeEnrollment,
  revokeGrant,
} from "./grants.js";
/** @param {unknown} error */
function failureMessage(error) {
  return error instanceof Error ? error.message : "The operation failed.";
}

const API = "/api/v1";
/** @type {string | null} */
let csrf = null;
/** @type {import("./types").Enrollment[]} */
let loadedEnrollments = [];
let selectedDevice = "";
let overviewGeneration = 0;
/** @type {import("./types").Suggestions | undefined} */
let endpoints;
/** @type {import("./types").Approval | null} */
let approval = null;
/** @typedef {import("./types").Controls} Controls */
/**
 * @template {string} K
 * @param {K} id
 * @returns {K extends keyof Controls ? Controls[K] : HTMLElement}
 */
function $(id) {
  const element = document.getElementById(id);
  if (!element) throw Error("Missing dashboard element " + id);
  return /** @type {K extends keyof Controls ? Controls[K] : HTMLElement} */ (element);
}
/** @param {string} s */
const dec = (s) =>
  Uint8Array.from(
    atob(
      s.replace(/-/g, "+").replace(/_/g, "/").padEnd(
        Math.ceil(s.length / 4) * 4,
        "=",
      ),
    ),
    (c) => c.charCodeAt(0),
  );
/** @param {ArrayBuffer} b */
const enc = (b) => {
  let s = "";
  for (const x of new Uint8Array(b)) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
};
/** @param {string} path
 * @param {RequestInit} [opt] */
async function req(path, opt = {}) {
  const h = new Headers(opt.headers || {});
  h.set("Accept", "application/json");
  if (opt.body) h.set("Content-Type", "application/json");
  if (csrf) h.set("X-Carrothole-CSRF", csrf);
  const r = await fetch(API + path, {
    ...opt,
    headers: h,
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  });
  if (r.status === 401) {
    const problem = await r.json().catch(() => null);
    if (problem?.error?.code === "bad-signature") {
      throw Error("Passkey verification failed. Try again.");
    }
    showLogin();
    throw Error("Session expired. Sign in again.");
  }
  if (!r.ok) throw Error(`Request failed (${r.status}).`);
  csrf = r.headers.get("X-Carrothole-CSRF") || csrf;
  return r.status === 204 ? null : r.json();
}
function showLogin() {
  closeApproval();
  $("workspace").hidden = true;
  $("sign-in").hidden = false;
  $("sign-out").hidden = true;
  csrf = null;
  loadedEnrollments = [];
  loadedPasskeys = null;
  endpoints = undefined;
  overviewGeneration++;
  passkeyGeneration++;
  $("refresh").disabled = false;
  $("workspace").ariaBusy = "false";
  for (const id of ["active-count", "pending-count", "serving-count", "persistent-count"]) {
    $(id).textContent = "—";
  }
  $("filter-pending").dataset.attention = "false";
  $("passkeys-section").open = false;
  $("passkeys-message").textContent = "Manage passkeys for owner access and team backup.";
  resetDevices(true);
  resetRoutes(true);
  detachAccess();
  for (const id of ["devices", "activity", "reservations", "passkey-list", "notice"]) {
    $(id).replaceChildren();
  }
}
/** @param {string} t */
function note(t, e = false) {
  $("notice").dataset.refreshError = "false";
  $("notice").textContent = t;
  $("notice").className = e ? "notice error" : "notice";
  $("notice").hidden = false;
}
/** @param {PublicKeyCredential & {response: AuthenticatorAssertionResponse}} c */
function assertion(c) {
  const r = c.response;
  return {
    credentialId: enc(c.rawId),
    clientDataJSON: enc(r.clientDataJSON),
    authenticatorData: enc(r.authenticatorData),
    signature: enc(r.signature),
    userHandle: r.userHandle ? enc(r.userHandle) : null,
  };
}
/**
 * @param {{rpId: string, ceremony: string, challenge: string, userId: string, timeoutMs: number, excludeCredentials: string[]}} options
 * @param {string} [previousCeremony]
 */
async function createPasskeyCredential(options, previousCeremony) {
  if (
    options.rpId !== location.hostname || !options.ceremony ||
    (previousCeremony !== undefined && options.ceremony === previousCeremony)
  ) {
    throw Error("Mismatched registration ceremony.");
  }
  if (!navigator.credentials || !globalThis.PublicKeyCredential) {
    throw Error("Passkey registration is unavailable in this browser.");
  }
  const credential = /** @type {PublicKeyCredential & {response: AuthenticatorAttestationResponse}} */ (await navigator.credentials.create({
    publicKey: {
      challenge: dec(options.challenge),
      rp: { id: options.rpId, name: "Carrothole" },
      user: {
        id: dec(options.userId),
        name: "owner",
        displayName: "Owner",
      },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }, {
        type: "public-key",
        alg: -8,
      }],
      timeout: options.timeoutMs,
      attestation: "none",
      authenticatorSelection: { userVerification: "required" },
      excludeCredentials: options.excludeCredentials.map((id) => ({
        type: "public-key",
        id: dec(id),
      })),
    },
  }));
  if (!credential) throw Error("Passkey registration was cancelled.");
  return {
    ceremony: options.ceremony,
    credentialId: enc(credential.rawId),
    clientDataJSON: enc(credential.response.clientDataJSON),
    attestationObject: enc(credential.response.attestationObject),
  };
}
/** @param {import("./types").PasskeyOptions} o
 * @param {AbortSignal} [signal] */
async function getAssertion(o, signal) {
  if (!navigator.credentials || !globalThis.PublicKeyCredential) {
    throw Error("Passkeys are unavailable in this browser.");
  }
  const c = await navigator.credentials.get({
    signal,
    publicKey: {
      challenge: dec(o.challenge),
      rpId: o.rpId,
      allowCredentials: o.allowCredentials.map((id) => ({
        type: "public-key",
        id: dec(id),
      })),
      timeout: o.timeoutMs,
      userVerification: "required",
    },
  });
  if (!c) throw Error("Passkey action cancelled.");
  return assertion(/** @type {PublicKeyCredential & {response: AuthenticatorAssertionResponse}} */ (c));
}
const SIGNATURE_LENGTH = 7143;
const DEFAULT_SIGNATURE_HINT =
  "Paste the 7,143-character signature printed by your terminal (whitespace is trimmed automatically).";

function hostDomain() {
  const host = String(location.hostname || "").toLowerCase();
  return host.startsWith("carrothole.") ? host.slice("carrothole.".length) : host || "example.com";
}

/** @type {WeakMap<Element, ReturnType<typeof setTimeout>>} */
const copyTimers = new WeakMap();
let lastCopyMessage = "";

/** @param {Element} button @param {boolean} ok */
function reportCopy(button, ok) {
  const tip = button.nextElementSibling;
  const prevTimer = copyTimers.get(button);
  if (prevTimer !== undefined) clearTimeout(prevTimer);
  button.removeAttribute?.("data-copied");
  button.removeAttribute?.("data-failed");
  let message = ok ? "Copied" : "Copy failed";
  if (message === lastCopyMessage) message += "\u00A0";
  lastCopyMessage = message;
  if (tip) tip.textContent = "";
  button.setAttribute?.(ok ? "data-copied" : "data-failed", "");
  const writeTip = () => {
    if (tip) tip.textContent = message;
  };
  if (typeof requestAnimationFrame === "function") requestAnimationFrame(writeTip);
  else writeTip();
  copyTimers.set(
    button,
    setTimeout(() => {
      button.removeAttribute?.("data-copied");
      button.removeAttribute?.("data-failed");
      if (tip) tip.textContent = "";
    }, 2000),
  );
}

/** @param {Element} button @param {Element} target */
async function copyFromTarget(button, target) {
  const isField = target.matches?.("input, textarea");
  const raw = isField
    ? /** @type {HTMLInputElement | HTMLTextAreaElement} */ (target).value
    : target.textContent || "";
  const value = raw.trim();
  if (!value) return;
  try {
    if (!navigator.clipboard?.writeText) throw Error("clipboard unavailable");
    await navigator.clipboard.writeText(value);
    reportCopy(button, true);
  } catch {
    reportCopy(button, false);
  }
}

if (typeof document.addEventListener === "function") {
  if ("CommandEvent" in globalThis) {
    document.addEventListener(
      "command",
      (event) => {
        const cmdEvent = /** @type {Event & {command?: string, source?: Element | null}} */ (event);
        if (cmdEvent.command === "--copy" && cmdEvent.source && cmdEvent.target instanceof Element) {
          void copyFromTarget(cmdEvent.source, cmdEvent.target);
        }
      },
      true,
    );
  } else {
    document.addEventListener("click", (event) => {
      if (event.defaultPrevented) return;
      const node = event.target;
      if (!(node instanceof Element)) return;
      const button = node.closest?.('button[command="--copy"]');
      if (!button) return;
      const targetId = button.getAttribute?.("commandfor");
      const target = targetId ? document.getElementById(targetId) : null;
      if (target) void copyFromTarget(button, target);
    });
  }
}

function updateSignatureStatus() {
  const input = $("owner-signature");
  const status = $("signature-status");
  const cleaned = input.value.replace(/\s+/g, "");
  if (cleaned !== input.value) input.value = cleaned;
  if (!cleaned) {
    status.textContent = DEFAULT_SIGNATURE_HINT;
    status.dataset.state = "";
    input.setAttribute?.("aria-invalid", "false");
    return;
  }
  if (cleaned.length === SIGNATURE_LENGTH && /^[A-Za-z0-9_-]{7143}$/.test(cleaned)) {
    status.textContent = "Signature ready (7,143 / 7,143 characters). Click Register passkey.";
    status.dataset.state = "valid";
    input.setAttribute?.("aria-invalid", "false");
    return;
  }
  status.textContent =
    `Received ${cleaned.length.toLocaleString()} of 7,143 characters. Copy only the signature line from your terminal (without the BEGIN/END lines).`;
  status.dataset.state = "invalid";
  input.setAttribute?.("aria-invalid", "true");
}

async function registerFirstPasskey() {
  const challengeOutput = $("registration-challenge");
  const copyChallenge = $("copy-challenge");
  const signatureInput = $("owner-signature");
  const submit = /** @type {HTMLButtonElement} */ ($("registration-form").querySelector("button[type=submit]"));
  signatureInput.value = "";
  updateSignatureStatus();
  let challenge;
  submit.disabled = true;
  copyChallenge.disabled = true;
  challengeOutput.value = "";
  $("challenge-button").disabled = true;
  try {
    challenge = await req("/owner/passkeys/challenges", { method: "POST" });
    challengeOutput.value = JSON.stringify(challenge);
    copyChallenge.disabled = false;
    submit.disabled = false;
    note(
      "Challenge created. Click Copy challenge, run carrothole owner-passkey in your terminal, and paste the signature below.",
    );
  } catch (e) {
    note(failureMessage(e) || "Could not create a registration challenge.", true);
    return;
  } finally {
    $("challenge-button").disabled = false;
  }
  $("registration-form").onsubmit = async (event) => {
    event.preventDefault();
    const cleaned = signatureInput.value.replace(/\s+/g, "");
    if (cleaned !== signatureInput.value) signatureInput.value = cleaned;
    if (!signatureInput.reportValidity()) return;
    const signature = signatureInput.value;
    signatureInput.value = "";
    updateSignatureStatus();
    submit.disabled = true;
    copyChallenge.disabled = true;
    $("challenge-button").disabled = true;
    try {
      const options = await req("/owner/passkeys/options", {
        method: "POST",
        body: JSON.stringify({ ceremony: challenge.ceremony, signature }),
      });
      const body = await createPasskeyCredential(options, challenge.ceremony);
      await req("/owner/passkeys/finish", {
        method: "POST",
        body: JSON.stringify(body),
      });
      challengeOutput.value = "";
      note("Passkey registered. Continue with passkey to sign in.");
      $("registration").open = false;
    } catch (e) {
      note(failureMessage(e) || "Passkey registration failed.", true);
    } finally {
      signatureInput.value = "";
      updateSignatureStatus();
      challengeOutput.value = "";
      copyChallenge.disabled = true;
      $("challenge-button").disabled = false;
    }
  };
}
async function enterWorkspace() {
  if (!csrf) throw Error("Host did not return a CSRF token.");
  $("notice").hidden = true;
  $("sign-in").hidden = true;
  $("workspace").hidden = false;
  $("sign-out").hidden = false;
  await load();
}

async function restoreSession() {
  try {
    await req("/owner/sign-in/resume", { method: "POST" });
    await enterWorkspace();
  } catch (error) {
    if (!$("sign-in").hidden) return;
    showLogin();
    note(failureMessage(error), true);
  }
}

async function signIn() {
  const button = $("sign-in-button");
  if (button.disabled) return;
  button.disabled = true;
  button.ariaBusy = "true";
  try {
    const o = await req("/owner/sign-in/challenges", { method: "POST" });
    const a = await getAssertion(o);
    await req("/owner/sign-in/finish", {
      method: "POST",
      body: JSON.stringify({ ceremony: o.ceremony, assertion: a }),
    });
    await enterWorkspace();
  } catch (e) {
    note(failureMessage(e), true);
  } finally {
    button.disabled = false;
    button.ariaBusy = "false";
  }
}
/** @template {keyof HTMLElementTagNameMap} T
 * @param {T} tag
 * @param {string} cls
 * @param {string} value */
const text = (tag, cls, value) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  n.textContent = value;
  return n;
};
/** @param {Pick<import("./types").GrantTerms, "scope">} grant */
function grantScopeLabel(grant) {
  if (grant.scope.protocol === "http-dynamic") return `HTTP · New names under ${grant.scope.zone}`;
  return grant.scope.protocol === "http"
    ? `HTTP · ${grant.scope.hostname}`
    : `${grant.scope.protocol.toUpperCase()} · ${grant.scope.ports.first}${
      grant.scope.ports.first === grant.scope.ports.last ? "" : `–${grant.scope.ports.last}`
    }`;
}
/** @param {import("./types").GrantListState} state */
function renderGrantList(state) {
  const extend = $("extend-access");
  extend.hidden = true;
  extend.onclick = null;
  const host = $("grant-list");
  const message = $("grant-list-message");
  const expanded = new Set(Array.from(host.children, row => {
    const details = /** @type {HTMLDetailsElement | null} */ (row.firstElementChild);
    return details?.open ? details.dataset.grant : undefined;
  }));
  host.replaceChildren();
  if (!state.enrollmentId) {
    message.textContent = "Choose an active device to load its grants.";
    return;
  }
  if (state.loading) {
    message.textContent = "Loading active grants…";
    return;
  }
  if (state.error) {
    message.textContent = state.error;
    return;
  }
  const enrollment = loadedEnrollments.find((item) =>
    item.id === state.enrollmentId && item.status === "active"
  );
  if (!enrollment) {
    message.textContent = "Choose an active device to load its grants.";
    return;
  }
  extend.hidden = false;
  extend.onclick = () => openApproval(enrollment, endpoints, state.grants);
  if (!state.grants.length) {
    message.textContent = "No access yet. Add a hostname or port to let this device open tunnels.";
    return;
  }
  message.textContent = "";
  for (const grant of state.grants) {
    const row = text("article", "grant-item", "");
    const details = text("details", "grant-item-details", "");
    details.dataset.grant = grant.id;
    details.open = expanded.has(grant.id);
    details.append(
      text("summary", "", grantScopeLabel(grant) + (grant.consent === "confirm" ? " · Ask first" : " · Automatic")),
      text("span", "meta", `Expires ${new Date(grant.expiresAt * 1000).toLocaleString()}`),
      text(
        "span",
        "meta",
        `Routes may last up to ${
          grant.maxLifetimeSeconds / 3600
        } hour(s) · quota ${grant.quota}`,
      ),
      text(
        "span",
        "meta",
        [
          grant.privateNetwork
            ? "Private network allowed"
            : "Loopback destinations only",
          grant.persistent ? "Persistent routes allowed" : "Temporary routes only",
        ].join(" · "),
      ),
    );
    const revoke = text("button", "danger", "Revoke");
    revoke.type = "button";
    revoke.setAttribute("aria-label", `Revoke ${grantScopeLabel(grant)} grant`);
    revoke.addEventListener("click", async () => {
      const current = loadedEnrollments.find((item) => item.id === state.enrollmentId);
      if (!current || current.status !== "active") {
        note("Refresh the active device before revoking this grant.", true);
        return;
      }
      if (
        !confirm(
          `Revoke ${
            grantScopeLabel(grant)
          } for ${current.label}? This ends the grant and its route authority.`,
        )
      ) return;
      revoke.disabled = true;
      try {
        await revokeGrant(current, grant, { request: req, getAssertion });
        note(`${grantScopeLabel(grant)} grant revoked.`);
        await load();
      } catch (error) {
        note(failureMessage(error) || "Grant revocation failed.", true);
        revoke.disabled = false;
      }
    });
    details.append(revoke);
    row.append(details);
    host.append(row);
  }
}
let routeGeneration = 0;
/** @param {string} id @param {number} generation */
async function loadRoutes(id, generation) {
  const host = $("request-list"),
    message = $("request-message");
  if (!id) {
    host.replaceChildren();
    $("device-requests").hidden = true;
    message.textContent = "";
    return;
  }
  try {
    let token = null, snapshot = null;
    const pending = [];
    for (let page = 0; page < 44; page++) {
      /** @type {{snapshot: string, nextPageToken: string | null, items: import("./types").Route[]}} */
      const result = await req(
        `/owner/enrollments/${encodeURIComponent(id)}/route-requests?limit=100` +
          (token ? "&pageToken=" + encodeURIComponent(token) : ""),
      );
      if (generation !== routeGeneration) return;
      if (
        !result.snapshot || (snapshot && result.snapshot !== snapshot) ||
        !Array.isArray(result.items) || result.items.length > 100 ||
        result.items.some((r) => r.enrollmentId !== id)
      ) throw Error("Invalid request list. Refresh to try again.");
      snapshot = result.snapshot;
      pending.push(...result.items.filter((r) => r.status === "awaiting"));
      token = result.nextPageToken;
      if (!token) break;
    }
    if (token) throw Error("Request history is too large to review.");
    host.replaceChildren();
    $("device-requests").hidden = pending.length === 0;
    message.textContent = pending.length
      ? "Check the destination and terms before approving."
      : "No requests awaiting approval.";
    for (const r of pending) {
      if (r.confirmBy === null || !Number.isSafeInteger(r.confirmBy)) {
        throw Error("Missing request deadline. Refresh to try again.");
      }
      const d = r.destination, p = r.public;
      const row = text("article", "grant-item", ""),
        details = text("div", "grant-item-details", "");
      const ip = d.address.includes(":") ? "[" + d.address + "]" : d.address;
      details.append(
        text(
          "strong",
          "",
          p.protocol.toUpperCase() + " " +
            (p.protocol === "http" ? p.hostname : p.port) + " → " + d.scheme + "://" +
            ip + ":" + d.port,
        ),
        text(
          "span",
          "meta",
          [
            r.privateNetwork ? "Private network" : "Loopback",
            r.persistent ? "Persistent" : "Temporary",
            r.lifetimeSeconds + " seconds",
            "Expires " + new Date(r.expiresAt * 1000).toLocaleString(),
            "Decide by " + new Date(r.confirmBy * 1000).toLocaleString(),
          ].join(" · "),
        ),
      );
      if (d.scheme === "https") {
        details.append(
          text(
            "span",
            "meta",
            "TLS name " + d.serverName + " · Trust root SHA-256 " + d.trustRootSha256,
          ),
        );
      }
      row.append(details);
      /** @type {HTMLButtonElement[]} */
      const buttons = [];
      for (const choice of /** @type {const} */ (["confirm", "deny"])) {
        const button = text(
          "button",
          choice === "deny" ? "danger" : "",
          choice === "deny" ? "Deny" : "Approve",
        );
        buttons.push(button);
        button.type = "button";
        button.addEventListener("click", async () => {
          if (generation !== routeGeneration || selectedDevice !== id) return;
          const enrollment = loadedEnrollments.find((e) => e.id === id);
          if (!enrollment) return;
          for (const b of buttons) b.disabled = true;
          try {
            await decideRoute(enrollment, r, choice, { request: req, getAssertion });
            if (generation !== routeGeneration) return;
            note(
              choice === "deny"
                ? "Request denied."
                : "Request approved. This does not confirm a live tunnel.",
            );
            await load();
          } catch (error) {
            if (generation === routeGeneration) {
              note(failureMessage(error) + " Refresh before trying again.", true);
            }
          }
        });
        row.append(button);
      }
      host.append(row);
    }
  } catch (error) {
    if (generation !== routeGeneration) return;
    host.replaceChildren();
    $("device-requests").hidden = false;
    message.textContent = failureMessage(error) || "Unable to load route requests.";
  }
}
// Publish grants and pending requests in one paint, even on a slow connection.
/** @type {import("./types").GrantListState | undefined} */
let nextGrants;
const grantListLoader = createGrantListLoader(req, state => {
  nextGrants = state;
  if (!state.enrollmentId) renderGrantList(state);
});
// Only one device owns the panel. Park it outside the list before replacing rows.
function detachAccess() {
  selectedDevice = "";
  const panel = $("device-access");
  panel.hidden = true;
  panel.inert = false;
  panel.ariaBusy = "false";
  $("workspace").append(panel);
  $("advanced-grant").open = false;
  $("grant-form").reset();
  grantListLoader.clear();
  void loadRoutes("", ++routeGeneration);
  refreshGrantForm();
}

/** @param {HTMLDetailsElement} row @param {string} id */
async function showAccess(row, id) {
  if (!row.open) {
    if (selectedDevice === id) detachAccess();
    return;
  }
  if (selectedDevice === id || !loadedEnrollments.some(item => item.id === id)) return;
  detachAccess();
  selectedDevice = id;
  $("grant-list-message").textContent = "Loading access…";
  await updateAccess(row, id);
}

/** @param {HTMLDetailsElement} row @param {string} id */
async function updateAccess(row, id) {
  const panel = $("device-access");
  row.insertBefore(panel, row.lastElementChild);
  panel.hidden = false;
  panel.inert = true;
  panel.ariaBusy = "true";
  refreshGrantForm();
  // Serialize management reads and invalidate any older device's response.
  const selection = ++routeGeneration;
  await grantListLoader.load(id);
  if (selection !== routeGeneration || selectedDevice !== id) return;
  const grants = nextGrants;
  await loadRoutes(id, selection);
  if (routeGeneration !== selection || selectedDevice !== id) return;
  if (grants?.enrollmentId === id) renderGrantList(grants);
  panel.inert = false;
  panel.ariaBusy = "false";
}
/** @param {import("./types").Enrollment} enrollment */
async function revokeDevice(enrollment) {
  const verb = enrollment.status === "pending" ? "Deny enrollment for" : "Permanently revoke";
  if (!confirm(`${verb} “${enrollment.label}”? This cannot be undone.`)) return;
  try {
    await revokeEnrollment(enrollment, { request: req, getAssertion });
    note(enrollment.status === "pending" ? "Enrollment denied." : "Device revoked.");
    await load();
  } catch (error) {
    note(failureMessage(error), true);
  }
}

const MAX_APPROVAL_SCOPES = 16;
const exactHostname = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** @param {string} value */
const isExactHostname = (value) =>
  exactHostname.test(value) && !/^\d+$/.test(value.split(".").at(-1) ?? "");
/**
 * @param {import("./types").Enrollment} enrollment
 * @param {import("./types").Suggestions} [suggestions]
 * @param {import("./types").Grant[]} [existing]
 */
function openApproval(enrollment, suggestions, existing = []) {
  const dialog = $("approval-dialog");
  if (dialog.open) return;
  const extending = enrollment.status === "active";
  $("approval-title").textContent = extending ? `Add access for ${enrollment.label}` : `Approve ${enrollment.label}`;
  $("approval-instructions").textContent = extending
    ? "Existing permissions stay unchanged. Review this device ID before adding access."
    : "Compare this phrase with the one displayed on the device.";
  $("approval-verification").hidden = extending;
  $("approval-verified").disabled = extending;
  $("approval-phrase").textContent = extending ? enrollment.id : enrollment.verificationPhrase;
  $("approval-form").reset();
  $("approval-advanced").open = false;
  $("approval-fields").disabled = false;
  $("approval-cancel").disabled = false;
  $("approval-message").textContent = "";
  const list = $("approval-scopes");
  list.replaceChildren();
  const choices = [];
  if (Array.isArray(suggestions?.http)) {
    for (const hostname of new Set(suggestions.http)) {
      if (typeof hostname === "string" && isExactHostname(hostname)) {
        choices.push(appendApprovalScope({ protocol: "http", hostname }));
      }
    }
  }
  for (const protocol of /** @type {const} */ (["tcp", "udp"])) {
    if (!Array.isArray(suggestions?.[protocol])) continue;
    for (const port of new Set(suggestions[protocol])) {
      if (!Number.isInteger(port) || port < 1 || port > 65535) continue;
      choices.push(appendApprovalScope({ protocol, ports: { first: port, last: port } }));
    }
  }
  $("approval-scope-message").textContent = "";
  for (const { scope, input } of choices) {
    input.disabled = existing.some(({ scope: current }) => {
      if (scope.protocol === "http") return current.protocol === "http" && current.hostname === scope.hostname;
      return current.protocol === scope.protocol && current.ports.first <= scope.ports.first &&
        current.ports.last >= scope.ports.first;
    });
    if (input.disabled) input.parentElement?.append(" (already granted)");
  }
  const available = choices.filter(({input}) => !input.disabled).length;
  const zone = suggestions?.trustedHttpZone;
  const dynamicZone = zone && isExactHostname(zone) &&
    !existing.some(g => g.scope.protocol === "http-dynamic") ? zone : undefined;
  $("approval-dynamic-choice").hidden = !dynamicZone;
  $("approval-dynamic").checked = false;
  $("approval-dynamic").disabled = !dynamicZone;
  $("approval-dynamic-label").textContent = dynamicZone
    ? `Allow new HTTP names under ${dynamicZone} without further approval. Temporary loopback routes only. DNS and certificates may take time.` : "";
  $("approval-trusted").disabled = (!available && !dynamicZone) || available > MAX_APPROVAL_SCOPES || Boolean(suggestions?.truncated);
  if ($("approval-trusted").disabled) {
    $("approval-scope-message").textContent = available
      ? "Too many endpoints for one approval. Select up to 16 at a time."
      : `No public hostnames are pre-configured on this host yet. Enter an exact hostname below (for example app.${hostDomain()}, also added to carrothole.json), or check "Approve this device now without granting any tunnel hostnames yet" and add access later.`;
  }
  $("approval-trusted").setAttribute?.("aria-pressed", "false");
  $("approval-restricted").setAttribute?.("aria-pressed", "false");
  approval = { enrollment, choices, dynamicZone, controller: null, committing: false };
  refreshApproval();
  dialog.showModal();
}

/** @param {import("./types").Scope} scope */
function appendApprovalScope(scope) {
  const input = document.createElement("input");
  input.type = "checkbox";
  const label = text("label", "check", "");
  label.append(input, text("span", "", grantScopeLabel({ scope })));
  $("approval-scopes").append(label);
  return { input, scope };
}

/** @param {boolean} trusted */
function chooseAccess(trusted) {
  if (!approval || approval.controller || (trusted && $("approval-trusted").disabled)) return;
  $("approval-trusted").setAttribute?.("aria-pressed", String(trusted));
  $("approval-restricted").setAttribute?.("aria-pressed", String(!trusted));
  for (const { input } of approval.choices) input.checked = trusted && !input.disabled;
  $("approval-dynamic").checked = trusted && Boolean(approval.dynamicZone);
  $("approval-confirm").checked = false;
  $("approval-persistent").checked = false;
  $("approval-expiry").value = trusted ? "31536000" : "86400";
  $("approval-lifetime").value = trusted ? "604800" : "3600";
  $("approval-quota").value = "1";
  $("approval-identity-only").checked = false;
  refreshApproval();
}

function addApprovalHost() {
  if (!approval || approval.controller) return;
  const field = $("approval-host");
  const hostname = field.value.trim().toLowerCase();
  const message = $("approval-scope-message");
  if (!isExactHostname(hostname)) {
    message.textContent = "Enter one exact HTTP hostname without a scheme, port or wildcard.";
    field.focus();
    return;
  }
  const existing = approval.choices.find(({ scope }) => scope.protocol === "http" && scope.hostname === hostname);
  if (existing?.input.disabled) {
    message.textContent = "This hostname already has a grant.";
    return;
  }
  if (!existing?.input.checked && approval.choices.filter(({ input }) => input.checked).length >= MAX_APPROVAL_SCOPES) {
    message.textContent = `Clear a selected scope before adding another. You can select up to ${MAX_APPROVAL_SCOPES}.`;
    return;
  }
  const choice = existing || appendApprovalScope({ protocol: "http", hostname });
  if (!existing) approval.choices.push(choice);
  choice.input.checked = true;
  field.value = "";
  message.textContent = `HTTP hostname ${hostname} selected.`;
  refreshApproval();
  field.focus();
}

function closeApproval() {
  if (!approval) return;
  approval.controller?.abort();
  approval = null;
  $("approval-dialog").close();
}

function refreshApproval() {
  if (!approval) return;
  const dynamic = approval.dynamicZone && $("approval-dynamic").checked;
  const exactCount = approval.choices.filter(({ input }) => input.checked).length;
  const count = exactCount + Number(Boolean(dynamic));
  for (const id of /** @type {const} */ (["approval-confirm", "approval-persistent"])) {
    $(id).disabled = Boolean(dynamic);
    if (dynamic) $(id).checked = false;
  }
  $("approval-options").hidden = !count;
  const extending = approval.enrollment.status === "active";
  $("approval-identity-only-choice").hidden = extending || Boolean(count);
  $("approval-identity-only").disabled = extending || Boolean(count);
  if (count) $("approval-identity-only").checked = false;
  $("approval-quota").disabled = !count;
  $("approval-submit").disabled = Boolean(approval.controller) || exactCount > MAX_APPROVAL_SCOPES || (extending && !count);
  $("approval-submit").textContent = extending ? "Add access with passkey" : count
    ? "Approve with passkey"
    : "Approve without route access";
  if (!count) {
    $("approval-review").textContent = extending ? "Select new endpoints to add." : "This device will have no route permissions.";
    return;
  }
  if (exactCount > MAX_APPROVAL_SCOPES) {
    $("approval-review").textContent = `You selected ${exactCount} scopes. Choose up to ${MAX_APPROVAL_SCOPES}.`;
    return;
  }
  /** @param {"approval-expiry" | "approval-lifetime"} id */
  const selectedLabel = (id) => $(id).selectedOptions[0].textContent.toLowerCase();
  const consent = $("approval-confirm").checked
    ? "Each route request needs confirmation."
    : "Matching route requests are allowed automatically.";
  const persistence = $("approval-persistent").checked
    ? "Persistent routes allowed."
    : "Temporary routes only.";
  const zoneReview = dynamic ? `New single-label names under ${approval.dynamicZone} are allowed. ` : "";
  $("approval-review").textContent = zoneReview + `${count} ${count === 1 ? "scope" : "scopes"}. ${consent} ${persistence} Each grant expires after ${selectedLabel("approval-expiry")}, allows ${$("approval-quota").value} open route request(s), and limits each route to ${selectedLabel("approval-lifetime")}.`;
}

/** @param {Event} event */
async function submitApproval(event) {
  event.preventDefault();
  const review = approval;
  if (!review || review.controller || (review.enrollment.status === "pending" && !$("approval-verified").checked) ||
    !$("approval-form").reportValidity()) return;
  const scopes = review.choices.filter(({ input }) => input.checked).map(({ scope }) => scope);
  const zone = $("approval-dynamic").checked ? review.dynamicZone : undefined;
  if (scopes.length > MAX_APPROVAL_SCOPES || (!zone && !scopes.length && (review.enrollment.status === "active" || !$("approval-identity-only").checked))) return;
  if ($("approval-host").value.trim()) {
    $("approval-scope-message").textContent = "Add the entered hostname or clear the field before approving.";
    $("approval-host").focus();
    return;
  }
  const quota = Number($("approval-quota").value);
  const maxLifetimeSeconds = Number($("approval-lifetime").value);
  const expiresAt = Math.floor(Date.now() / 1000) + Number($("approval-expiry").value);
  /** @type {import("./types").GrantSpec[]} */
  const grants = scopes.map((scope) => ({
    scope,
    consent: $("approval-confirm").checked ? "confirm" : "automatic",
    privateNetwork: false,
    persistent: $("approval-persistent").checked,
    maxLifetimeSeconds,
    quota,
    expiresAt,
  }));
  const controller = new AbortController();
  review.controller = controller;
  $("approval-fields").disabled = true;
  refreshApproval();
  $("approval-message").textContent = "Confirm with your passkey.";
  try {
    await approveEnrollment(review.enrollment, grants, {
      extendAccess: review.enrollment.status === "active",
      trustedHttp: zone ? {zone, quota, maxLifetimeSeconds, expiresAt} : undefined,
      request: req,
      getAssertion,
      signal: controller.signal,
      beforeSubmit() {
        review.committing = true;
        $("approval-cancel").disabled = true;
        $("approval-message").textContent = "Saving approval…";
      },
    });
    if (approval !== review) return;
    closeApproval();
    note(review.enrollment.status === "active" ? "Device access updated." : grants.length || zone ? "Device approved with the selected permissions." : "Device approved without route access.");
    await load();
    $("refresh").focus({preventScroll: true});
  } catch (error) {
    if (approval !== review) return;
    $("approval-message").textContent = error instanceof Error && error.name === "NotAllowedError"
      ? "Passkey confirmation cancelled or timed out. You can try again."
      : failureMessage(error) || "Could not approve this device.";
  } finally {
    if (approval === review) {
      review.controller = null;
      review.committing = false;
      $("approval-fields").disabled = false;
      $("approval-cancel").disabled = false;
      refreshApproval();
    }
  }
}

/** @returns {import("./types").GrantSpec} */
function selectedGrant() {
  const protocol = $("grant-protocol").value;
  if (protocol !== "http" && protocol !== "tcp" && protocol !== "udp") throw Error("Invalid protocol.");
  /** @type {import("./types").Scope} */
  const scope = protocol === "http"
    ? { protocol, hostname: $("grant-host").value.trim().toLowerCase() }
    : {
      protocol,
      ports: {
        first: Number($("grant-port-first").value),
        last: Number($("grant-port-last").value),
      },
    };
  const lifetime = Number($("grant-expiry").value);
  return {
    scope,
    consent: $("grant-consent").value === "automatic" ? "automatic" : "confirm",
    privateNetwork: $("grant-private").checked,
    persistent: $("grant-persistent").checked,
    maxLifetimeSeconds: Number($("grant-route-lifetime").value),
    quota: Number($("grant-quota").value),
    expiresAt: Math.floor(Date.now() / 1000) + lifetime,
  };
}
function refreshGrantForm() {
  const http = $("grant-protocol").value === "http";
  $("grant-host-field").hidden = !http;
  $("grant-host").required = http;
  $("grant-ports-field").hidden = http;
  for (const id of /** @type {const} */ (["grant-port-first", "grant-port-last"])) {
    $(id).required = !http;
  }
  const device = loadedEnrollments.find((item) => item.id === selectedDevice);
  const grant = selectedGrant();
  const scope = grant.scope.protocol === "http"
    ? (grant.scope.hostname || "[exact hostname]")
    : `${grant.scope.ports.first}–${grant.scope.ports.last}`;
  const protocol = http ? "HTTP" : grant.scope.protocol.toUpperCase();
  const expires = new Date(grant.expiresAt * 1000).toLocaleString();
  const consent = grant.consent === "confirm"
    ? "each route request needs owner confirmation"
    : "matching route requests are automatically allowed";
  const terms = [
    `${protocol} · ${scope}`,
    consent,
    `grant ends ${expires}`,
    `each route can last up to ${grant.maxLifetimeSeconds / 3600} hour(s)`,
    `up to ${grant.quota} open request(s)`,
    grant.privateNetwork
      ? "private network destinations allowed"
      : "loopback destinations only",
    grant.persistent ? "persistent routes allowed" : "routes are temporary",
  ];
  $("grant-review").textContent = device
    ? `Grant for ${device.label}: ${terms.join(" · ")}.`
    : `Choose an active device. ${terms.join(" · ")}.`;
  $("grant-submit").disabled = !device;
}
/** @param {Event} event */
async function submitGrant(event) {
  event.preventDefault();
  const form = $("grant-form");
  if (!form.reportValidity()) return;
  const enrollment = loadedEnrollments.find((item) =>
    item.id === selectedDevice
  );
  if (!enrollment || enrollment.status !== "active") {
    note("Choose an active device before creating a grant.", true);
    return;
  }
  const grant = selectedGrant();
  if (
    grant.scope.protocol !== "http" &&
    grant.scope.ports.first > grant.scope.ports.last
  ) {
    note("The first port must not be greater than the last port.", true);
    return;
  }
  if (
    grant.scope.protocol !== "http" &&
    grant.scope.ports.last - grant.scope.ports.first + 1 > 4096
  ) {
    note("A grant can cover at most 4,096 public ports.", true);
    return;
  }
  if (
    grant.scope.protocol === "http" &&
    !isExactHostname(grant.scope.hostname)
  ) {
    note(
      "Enter one exact public hostname, without a scheme, port, or wildcard.",
      true,
    );
    return;
  }
  const submit = $("grant-submit");
  submit.disabled = true;
  try {
    await createGrant(enrollment, grant, { request: req, getAssertion });
    if (selectedDevice === enrollment.id) {
      $("grant-form").reset();
      $("advanced-grant").open = false;
    }
    note(`Grant created for ${enrollment.label}.`);
    await load();
  } catch (e) {
    note(failureMessage(e) || "Grant creation failed.", true);
  } finally {
    refreshGrantForm();
  }
}
/** @param {string} group @param {Record<string, string>} labels */
function overviewFilter(group, labels) {
  const clear = $("clear-" + group);
  /** @param {string} key */
  function apply(key) {
    for (const name of Object.keys(labels)) {
      $("filter-" + name).ariaPressed = String(name === key);
    }
    let matches = 0;
    for (const child of Array.from($(group).children)) {
      const row = /** @type {HTMLElement} */ (child);
      if (row.dataset.filters === undefined) continue;
      row.hidden = Boolean(key) && !row.dataset.filters.split(" ").includes(key);
      if (!row.hidden) matches++;
    }
    clear.hidden = !key;
    clear.textContent = key ? labels[key] + " (" + matches + ") · Show all" : "";
  }
  for (const key of Object.keys(labels)) {
    const button = $("filter-" + key);
    button.addEventListener("click", () => {
      const selected = button.ariaPressed !== "true";
      apply(selected ? key : "");
      if (selected) clear.focus();
    });
  }
  clear.addEventListener("click", () => {
    const selected = Object.keys(labels).find(key => $("filter-" + key).ariaPressed === "true");
    apply("");
    if (selected) $("filter-" + selected).focus();
  });
  return (clearSelection = false) => {
    const current = Object.keys(labels).find(key => $("filter-" + key).ariaPressed === "true");
    apply(clearSelection ? "" : current || "");
  };
}
const resetDevices = overviewFilter("devices", { pending: "Devices needing review", active: "Approved devices" });
const resetRoutes = overviewFilter("reservations", { serving: "Serving tunnels", persistent: "Persistent routes" });

/** @param {{reservations: {protocol:string, hostname:string|null, port:number|null, persistent:boolean, state:string, serving:boolean, device?:string|null}[], events: {event:string, action?:string, at:number}[], truncated:boolean}} data */
function renderOverview(data) {
  const routes = $("reservations"), activity = $("activity");
  routes.replaceChildren();
  activity.replaceChildren();
  $("serving-count").textContent = String(data.reservations.filter((item) => item.serving === true).length) + (data.truncated ? "+" : "");
  const count = data.reservations.filter((item) => item.persistent).length;
  $("persistent-count").textContent = String(count) + (data.truncated ? "+" : "");
  for (const item of data.reservations) {
    const row = text("article", "device tunnel", "");
    const safeHost = typeof item.hostname === "string" && isExactHostname(item.hostname);
    let title;
    if (safeHost) {
      const link = document.createElement("a");
      link.className = "device-main";
      link.href = "https://" + item.hostname;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = item.hostname;
      title = link;
    } else {
      title = text(
        "strong",
        "device-main",
        item.hostname || item.protocol.toUpperCase() + " · " + item.port,
      );
    }
    const kind = item.persistent ? "Persistent" : "Temporary";
    const meta = item.device ? `${item.device} · ${kind}` : kind;
    row.append(
      title,
      text("span", "meta", meta),
      text("span", item.serving ? "tag active" : "tag", item.serving === true ? "Serving" : item.state === "ready" ? "Offline" : item.state === "provisioning" ? "Setting up DNS and HTTPS" : item.state === "failed" ? "Publication blocked" : item.state),
    );
    row.dataset.filters = [item.serving === true ? "serving" : "", item.persistent ? "persistent" : ""].join(" ");
    routes.append(row);
  }
  if (!data.reservations.length) {
    const empty = text("div", "empty empty-guide", "");
    empty.append(
      text("p", "", "No tunnels yet."),
      text(
        "p",
        "meta",
        "After approving a device, run carrothole connector in one terminal and carrothole http 3000 in another.",
      ),
    );
    routes.append(empty);
  }
  if (data.truncated) {
    routes.append(text("p", "meta", "Showing the first 100 reservations."));
  }
  resetRoutes();
  for (const item of data.events) {
    const row = text("article", "device", "");
    row.append(
      text(
        "span",
        "device-main",
        item.action ? item.event + " · " + item.action : item.event,
      ),
      text("time", "meta", new Date(item.at * 1000).toLocaleString()),
    );
    activity.append(row);
  }
}
async function load() {
  const host = $("devices");
  const generation = ++overviewGeneration;
  $("refresh").disabled = true;
  $("workspace").ariaBusy = "true";
  try {
    const overview = await req("/owner/overview");
    if (generation !== overviewGeneration) return;
    /** @type {import("./types").Enrollment[]} */
    const items = [];
    let next = null;
    /** @type {import("./types").Suggestions | undefined} */
    let suggestions;
    do {
      const page = await req(
        "/owner/enrollments?limit=100" +
          (next ? "&pageToken=" + encodeURIComponent(next) : ""),
      );
      if (generation !== overviewGeneration) return;
      if (!next) suggestions = page.suggestions;
      items.push(...page.items);
      next = page.nextPageToken;
    } while (next);
    const previous = selectedDevice;
    const expandedIdentities = new Set(Array.from(host.children, row => {
      const identity = /** @type {HTMLDetailsElement | null} */ (row.lastElementChild);
      return identity?.open ? identity.dataset.enrollment : undefined;
    }));
    if ($("notice").dataset.refreshError === "true") $("notice").hidden = true;
    renderOverview(overview);
    const reviewCount = items.filter(x => x.status === "pending" || (x.pendingRequests ?? 0) > 0).length;
    $("pending-count").textContent = String(reviewCount);
    $("filter-pending").dataset.attention = String(reviewCount > 0);
    $("active-count").textContent = String(items.filter((x) => x.status === "active").length);
    // Park the shared panel for this synchronous DOM swap. Preserve drafts
    // only when the exact same active enrollment is still selected.
    if (previous) $("workspace").append($("device-access"));
    host.replaceChildren();
    endpoints = suggestions;
    loadedEnrollments = items.filter(item => item.status === "active");
    if (!items.length) {
      detachAccess();
      resetDevices();
      const empty = text("div", "empty empty-guide", "");
      const cmdId = "login-cmd-snippet";
      const snippet = text("div", "cmd-snippet", "");
      const code = text("code", "", `carrothole login ${hostDomain()}`);
      code.id = cmdId;
      const wrap = text("span", "copy", "");
      const copyBtn = text("button", "copy-button", "Copy command");
      copyBtn.type = "button";
      copyBtn.setAttribute?.("command", "--copy");
      copyBtn.setAttribute?.("commandfor", cmdId);
      const tip = text("span", "tip", "");
      tip.setAttribute?.("role", "status");
      wrap.append(copyBtn, tip);
      snippet.append(code, wrap);
      empty.append(
        text("p", "", "No devices paired yet."),
        snippet,
        text("p", "meta", "1. Run this command on the device you want to connect. 2. Refresh this page to review and approve it."),
      );
      host.append(empty);
      return;
    }
    let restore;
    // Keep requests visible above approved devices and retired identities.
    /** @param {import("./types").Enrollment} item */
    const rank = item => item.status === "pending" ? 0 : item.pendingRequests ? 1 : item.status === "active" ? 2 : 3;
    for (const e of items.sort((a, b) => rank(a) - rank(b))) {
      if (e.status === "pending") {
        const request = text("article", "device pending-device", "");
        request.dataset.filters = e.status;
        const review = text("button", "primary", "Review");
        review.type = "button";
        review.addEventListener("click", () => openApproval(e, suggestions));
        const deny = text("button", "danger", "Deny");
        deny.type = "button";
        deny.addEventListener("click", () => revokeDevice(e));
        const info = text("div", "device-main", "");
        info.append(text("strong", "", e.label), text("div", "meta", "Pending approval"));
        request.append(info, review, deny);
        host.append(request);
        continue;
      }
      const row = text("details", "device-info", "");
      row.name = "device-info";
      row.dataset.filters = e.pendingRequests ? "active pending" : e.status;
      const summary = text("summary", "device", "");
      const title = text("span", "device-main", "");
      title.append(text("strong", "", e.label));
      if (e.status === "active" && Number.isInteger(e.activeGrants)) {
        title.append(text("span", "grant-count", e.activeGrants
          ? `${e.activeGrants} active grant${e.activeGrants === 1 ? "" : "s"}`
          : "No tunnel access"));
      }
      summary.append(title, e.pendingRequests
        ? text("span", "tag pending", `${e.pendingRequests} to review`)
        : text("span", `tag ${e.status}`, e.status === "active" ? "Approved" : e.status));

      row.append(summary);
      const identity = text("details", "secondary identity", "");
      identity.dataset.enrollment = e.id;
      identity.open = expandedIdentities.has(e.id);
      identity.append(
        text("summary", "", "Device details"),
        text("div", "meta", `Added ${new Date(e.createdAt * 1000).toLocaleDateString()} · ${e.id}`),
        text("div", "device-phrase", `Verification phrase: ${e.verificationPhrase}`),
      );
      if (e.status === "active") {
        const revoke = text("button", "danger", "Revoke device");
        revoke.type = "button";
        revoke.addEventListener("click", () => revokeDevice(e));
        identity.append(revoke);
        row.addEventListener("toggle", () => {
          if (row.isConnected) return showAccess(row, e.id);
        });
        if (e.id === previous) restore = row;
      } else {
        identity.open = true;
      }
      row.append(identity);
      host.append(row);
    }
    resetDevices();
    if (restore) {
      restore.open = true;
      await updateAccess(restore, previous);
    } else {
      detachAccess();
    }
  } catch (e) {
    if (generation !== overviewGeneration) return;
    if (loadedEnrollments.length || $("active-count").textContent !== "—") {
      note("Refresh failed. Showing the previous snapshot. " + failureMessage(e), true);
      $("notice").dataset.refreshError = "true";
    } else {
      host.replaceChildren(text("div", "empty", failureMessage(e)));
    }
  } finally {
    if (generation === overviewGeneration) {
      $("refresh").disabled = false;
      $("workspace").ariaBusy = "false";
    }
  }
}
$("sign-in-button").addEventListener("click", signIn);
$("grant-protocol").addEventListener("change", refreshGrantForm);
for (
  const id of [
    "grant-host",
    "grant-port-first",
    "grant-port-last",
    "grant-consent",
    "grant-expiry",
    "grant-route-lifetime",
    "grant-quota",
    "grant-private",
    "grant-persistent",
  ]
) {
  $(id).addEventListener("input", refreshGrantForm);
  $(id).addEventListener("change", refreshGrantForm);
}
$("grant-form").addEventListener("submit", submitGrant);
$("approval-form").addEventListener("submit", submitApproval);
$("approval-form").addEventListener("input", refreshApproval);
$("approval-trusted").addEventListener("click", () => chooseAccess(true));
$("approval-restricted").addEventListener("click", () => chooseAccess(false));
$("approval-add-host").addEventListener("click", addApprovalHost);
$("approval-host").addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    event.preventDefault();
    addApprovalHost();
  }
});
$("approval-quota").addEventListener("invalid", () => { $("approval-advanced").open = true; });
$("approval-dialog").addEventListener("cancel", (event) => {
  event.preventDefault();
  if (!approval?.committing) closeApproval();
});
$("approval-cancel").addEventListener("click", () => {
  if (!approval?.committing) closeApproval();
});
/** @type {{revision: number, digest: string, items: {id: string, digest: string, createdAt: number, lastUsedAt: number | null}[]} | null} */
let loadedPasskeys = null;
let passkeyGeneration = 0;
async function loadPasskeys() {
  const host = $("passkey-list");
  const msg = $("passkeys-message");
  const generation = ++passkeyGeneration;
  try {
    /** @type {{revision: number, digest: string, items: {id: string, digest: string, createdAt: number, lastUsedAt: number | null}[]}} */
    const data = await req("/owner/passkeys");
    if (generation !== passkeyGeneration) return;
    loadedPasskeys = data;
    host.replaceChildren();
    msg.textContent = data.items.length + " active passkey" + (data.items.length === 1 ? "" : "s") + ".";
    for (const item of data.items) {
      const row = text("article", "grant-item", "");
      const details = text("div", "grant-item-details", "");
      details.append(
        text("strong", "", "Passkey " + item.id.slice(0, 12) + "…"),
        text(
          "span",
          "meta",
          "Added " + new Date(item.createdAt * 1000).toLocaleString() +
            (item.lastUsedAt ? " · Last used " + new Date(item.lastUsedAt * 1000).toLocaleString() : ""),
        ),
      );
      const remove = text("button", "danger", "Remove");
      remove.type = "button";
      remove.disabled = data.items.length <= 1;
      remove.addEventListener("click", async () => {
        if (!loadedPasskeys || loadedPasskeys.items.length <= 1) return;
        remove.disabled = true;
        try {
          await removePasskey(item.id, item.digest, loadedPasskeys.revision, { request: req, getAssertion });
          note("Passkey removed.");
          await loadPasskeys();
        } catch (e) {
          note(failureMessage(e) || "Could not remove passkey.", true);
          await loadPasskeys();
        }
      });
      row.append(details, remove);
      host.append(row);
    }
  } catch (e) {
    if (generation !== passkeyGeneration) return;
    msg.textContent = failureMessage(e) || "Could not load passkeys.";
  }
}
async function addOwnerPasskey() {
  const button = $("add-passkey-button");
  button.disabled = true;
  try {
    if (!loadedPasskeys) await loadPasskeys();
    if (!loadedPasskeys) throw Error("Could not load passkeys.");
    const options = await requestAddPasskeyOptions(
      loadedPasskeys.digest,
      loadedPasskeys.revision,
      { request: req, getAssertion },
    );
    const body = await createPasskeyCredential(options);
    await req("/owner/passkeys/add/finish", {
      method: "POST",
      body: JSON.stringify(body),
    });
    note("Additional passkey registered.");
    await loadPasskeys();
  } catch (e) {
    note(failureMessage(e) || "Could not add passkey.", true);
  } finally {
    button.disabled = false;
  }
}
$("passkeys-section").addEventListener("toggle", () => {
  if ($("passkeys-section").open) void loadPasskeys();
});
$("add-passkey-button").addEventListener("click", () => { void addOwnerPasskey(); });
$("owner-signature").addEventListener("input", updateSignatureStatus);
$("challenge-button").addEventListener("click", registerFirstPasskey);
$("refresh").addEventListener("click", load);
$("sign-out").addEventListener("click", async () => {
  try {
    await req("/owner/session", { method: "DELETE" });
    showLogin();
  } catch {
    note("Sign-out failed. Try again before leaving this device.", true);
  }
});

void restoreSession();
