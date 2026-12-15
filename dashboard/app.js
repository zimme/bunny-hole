import { digest } from "./digest.js";
import {
  createGrant,
  createGrantListLoader,
  decideRoute,
  revokeGrant,
} from "./grants.js";
const API = "/api/v1";
let csrf = null;
let loadedEnrollments = [];
const $ = (id) => document.getElementById(id);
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
const enc = (b) => {
  let s = "";
  for (const x of new Uint8Array(b)) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
};
async function req(path, opt = {}) {
  const h = new Headers(opt.headers || {});
  h.set("Accept", "application/json");
  if (opt.body) h.set("Content-Type", "application/json");
  if (csrf) h.set("X-Bunny-Hole-CSRF", csrf);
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
  csrf = r.headers.get("X-Bunny-Hole-CSRF") || csrf;
  return r.status === 204 ? null : r.json();
}
function showLogin() {
  $("workspace").hidden = true;
  $("sign-in").hidden = false;
  $("sign-out").hidden = true;
  csrf = null;
  loadedEnrollments = [];
  $("grant-device").value = "";
  grantListLoader.clear();
  void loadRoutes("");
  refreshGrantForm();
  for (const id of ["devices", "activity", "reservations", "notice"]) {
    $(id).replaceChildren();
  }
}
function note(t, e = false) {
  $("notice").textContent = t;
  $("notice").className = e ? "notice error" : "notice";
  $("notice").hidden = false;
}
function b64(b) {
  return enc(b);
}
function assertion(c) {
  const r = c.response;
  return {
    credentialId: b64(c.rawId),
    clientDataJSON: b64(r.clientDataJSON),
    authenticatorData: b64(r.authenticatorData),
    signature: b64(r.signature),
    userHandle: r.userHandle ? b64(r.userHandle) : null,
  };
}
async function getAssertion(o) {
  if (!navigator.credentials || !globalThis.PublicKeyCredential) {
    throw Error("Passkeys are unavailable in this browser.");
  }
  const c = await navigator.credentials.get({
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
  return assertion(c);
}
async function registerFirstPasskey() {
  const challengeOutput = $("registration-challenge");
  const signatureInput = $("owner-signature");
  const submit = $("registration-form").querySelector("button[type=submit]");
  signatureInput.value = "";
  let challenge;
  submit.disabled = true;
  challengeOutput.value = "";
  $("challenge-button").disabled = true;
  try {
    challenge = await req("/owner/passkeys/challenges", { method: "POST" });
    challengeOutput.value = JSON.stringify(challenge);
    submit.disabled = false;
    note(
      "Challenge created. Compare the host fingerprint independently, then sign it in your private terminal.",
    );
  } catch (e) {
    note(e.message || "Could not create a registration challenge.", true);
    return;
  } finally {
    $("challenge-button").disabled = false;
  }
  $("registration-form").onsubmit = async (event) => {
    event.preventDefault();
    if (!signatureInput.reportValidity()) return;
    const signature = signatureInput.value;
    signatureInput.value = "";
    submit.disabled = true;
    $("challenge-button").disabled = true;
    try {
      const options = await req("/owner/passkeys/options", {
        method: "POST",
        body: JSON.stringify({ ceremony: challenge.ceremony, signature }),
      });
      if (
        options.rpId !== location.hostname || !options.ceremony ||
        options.ceremony === challenge.ceremony
      ) {
        throw Error("Mismatched registration ceremony.");
      }
      if (!navigator.credentials || !globalThis.PublicKeyCredential) {
        throw Error("Passkey registration is unavailable in this browser.");
      }
      const credential = await navigator.credentials.create({
        publicKey: {
          challenge: dec(options.challenge),
          rp: { id: options.rpId, name: "Bunny Hole" },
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
      });
      if (!credential) throw Error("Passkey registration was cancelled.");
      await req("/owner/passkeys/finish", {
        method: "POST",
        body: JSON.stringify({
          ceremony: options.ceremony,
          credentialId: enc(credential.rawId),
          clientDataJSON: enc(credential.response.clientDataJSON),
          attestationObject: enc(credential.response.attestationObject),
        }),
      });
      challengeOutput.value = "";
      note("Passkey registered. Continue with passkey to sign in.");
      $("registration").open = false;
    } catch (e) {
      note(e.message || "Passkey registration failed.", true);
    } finally {
      signatureInput.value = "";
      challengeOutput.value = "";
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
    note(error.message, true);
  }
}

async function signIn() {
  try {
    const o = await req("/owner/sign-in/challenges", { method: "POST" });
    const a = await getAssertion(o);
    await req("/owner/sign-in/finish", {
      method: "POST",
      body: JSON.stringify({ ceremony: o.ceremony, assertion: a }),
    });
    await enterWorkspace();
  } catch (e) {
    note(e.message, true);
  }
}
const text = (tag, cls, value) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  n.textContent = value;
  return n;
};
function grantScopeLabel(grant) {
  return grant.scope.protocol === "http"
    ? `HTTP · ${grant.scope.hostname}`
    : `${grant.scope.protocol.toUpperCase()} · ${grant.scope.ports.first}–${grant.scope.ports.last}`;
}
function renderGrantList(state) {
  const host = $("grant-list");
  const message = $("grant-list-message");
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
  if (!state.grants.length) {
    message.textContent = `No active grants for ${enrollment.label}.`;
    return;
  }
  message.textContent = `Active grants for ${enrollment.label}.`;
  for (const grant of state.grants) {
    const row = text("article", "grant-item", "");
    const details = text("div", "grant-item-details", "");
    details.append(
      text("strong", "", grantScopeLabel(grant)),
      text(
        "span",
        "meta",
        grant.consent === "confirm"
          ? "Owner confirmation required for each route"
          : "Matching route requests are automatically allowed",
      ),
      text(
        "span",
        "meta",
        `Grant expires ${new Date(grant.expiresAt * 1000).toLocaleString()}`,
      ),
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
        note(error.message || "Grant revocation failed.", true);
        revoke.disabled = false;
      }
    });
    row.append(details, revoke);
    host.append(row);
  }
}
let routeGeneration = 0;
async function loadRoutes(id) {
  const generation = ++routeGeneration,
    host = $("request-list"),
    message = $("request-message");
  host.replaceChildren();
  message.textContent = id
    ? "Loading requests…"
    : "Choose an active device to review requests.";
  if (!id) return;
  try {
    let token = null, snapshot = null;
    const pending = [];
    for (let page = 0; page < 44; page++) {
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
    message.textContent = pending.length
      ? "Check the destination and terms before approving."
      : "No requests awaiting approval.";
    for (const r of pending) {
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
      const buttons = [];
      for (const choice of ["confirm", "deny"]) {
        const button = text(
          "button",
          choice === "deny" ? "danger" : "",
          choice === "deny" ? "Deny" : "Approve",
        );
        buttons.push(button);
        button.type = "button";
        button.addEventListener("click", async () => {
          if (generation !== routeGeneration || $("grant-device").value !== id) return;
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
              note(error.message + " Refresh before trying again.", true);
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
    message.textContent = error.message || "Unable to load route requests.";
  }
}
const grantListLoader = createGrantListLoader(req, renderGrantList);
async function loadSelectedGrantList() {
  const id = $("grant-device").value;
  // The host accepts one management database job at a time. Invalidate the
  // old selection before waiting so a late reply cannot restore its buttons.
  void loadRoutes("");
  const selection = routeGeneration;
  await grantListLoader.load(id);
  if (selection === routeGeneration && id) await loadRoutes(id);
}
async function mutate(e, action) {
  if (
    !confirm(
      `${
        action === "approve" ? "Approve" : "Permanently revoke"
      } “${e.label}” (${e.verificationPhrase})? ${
        action === "approve" ? "Approval grants no routes." : "This cannot be undone."
      }`,
    )
  ) return;
  try {
    const subject = await digest(e),
      actionName = `enrollment.${action}`,
      c = await req("/owner/commands/challenges", {
        method: "POST",
        body: JSON.stringify({
          verifier: "passkey",
          action: actionName,
          subject,
          expectedRevision: e.revision,
        }),
      });
    if (
      c.scope.purpose !== "command" || c.scope.action !== actionName ||
      c.scope.subject !== subject || c.scope.expectedRevision !== e.revision ||
      c.options.verifier !== "passkey"
    ) throw Error("Mismatched approval challenge. No action was taken.");
    const assertionProof = await getAssertion(c.options);
    await req(`/owner/enrollments/${encodeURIComponent(e.id)}/${action}`, {
      method: "POST",
      body: JSON.stringify({
        ceremony: c.options.ceremony,
        verifier: "passkey",
        action: actionName,
        subject,
        expectedRevision: e.revision,
        assertion: assertionProof,
      }),
    });
    note(
      action === "approve"
        ? "Device approved. It has no route grants."
        : "Device revoked.",
    );
    await load();
  } catch (x) {
    note(x.message, true);
  }
}
function selectedGrant() {
  const protocol = $("grant-protocol").value;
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
    consent: $("grant-consent").value,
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
  for (const id of ["grant-port-first", "grant-port-last"]) {
    $(id).required = !http;
  }
  const device = loadedEnrollments.find((item) => item.id === $("grant-device").value);
  const grant = selectedGrant();
  const scope = http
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
async function submitGrant(event) {
  event.preventDefault();
  const form = $("grant-form");
  if (!form.reportValidity()) return;
  const enrollment = loadedEnrollments.find((item) =>
    item.id === $("grant-device").value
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
    !/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
      .test(grant.scope.hostname)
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
    note(`Grant created for ${enrollment.label}.`);
    await load();
  } catch (e) {
    note(e.message || "Grant creation failed.", true);
  } finally {
    refreshGrantForm();
  }
}
async function loadOverview() {
  const routes = $("reservations"), activity = $("activity");
  routes.replaceChildren();
  activity.replaceChildren();
  $("persistent-count").textContent = "—";
  $("serving-count").textContent = "—";
  const data = await req("/owner/overview");
  $("serving-count").textContent = String(data.reservations.filter((item) => item.serving === true).length) + (data.truncated ? "+" : "");
  const count = data.reservations.filter((item) => item.persistent).length;
  $("persistent-count").textContent = String(count) +
    (data.truncated && count === 100 ? "+" : "");
  for (const item of data.reservations) {
    const row = text("article", "device", "");
    row.append(
      text(
        "strong",
        "device-main",
        item.hostname || item.protocol.toUpperCase() + " · " + item.port,
      ),
      text("span", "meta", item.persistent ? "Persistent" : "Temporary"),
      text("span", "tag", item.serving === true ? "Serving" : item.state === "ready" ? "Offline" : item.state),
    );
    routes.append(row);
  }
  if (!data.reservations.length) {
    routes.append(text("p", "empty", "No route reservations."));
  }
  if (data.truncated) {
    routes.append(text("p", "meta", "Showing the first 100 reservations."));
  }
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
  host.replaceChildren(text("div", "empty", "Loading enrollments…"));
  try {
    await loadOverview();
    const items = [];
    let next = null;
    do {
      const page = await req(
        "/owner/enrollments?limit=100" +
          (next ? "&pageToken=" + encodeURIComponent(next) : ""),
      );
      items.push(...page.items);
      next = page.nextPageToken;
    } while (next);
    $("pending-count").textContent = items.filter((x) => x.status === "pending").length;
    $("active-count").textContent = items.filter((x) => x.status === "active").length;
    host.replaceChildren();
    if (!items.length) {
      loadedEnrollments = [];
      const picker = $("grant-device");
      picker.replaceChildren(new Option("No active devices", ""));
      picker.disabled = true;
      refreshGrantForm();
      await Promise.all([grantListLoader.load(""), loadRoutes("")]);
      host.append(
        text(
          "div",
          "empty",
          "No devices yet. Connect a device to start an enrollment.",
        ),
      );
      return;
    }
    for (const e of items) {
      const row = text("article", "device", ""),
        info = text("div", "device-main", "");
      info.append(
        text("strong", "", e.label),
        text(
          "div",
          "meta",
          `Added ${
            new Date(e.createdAt * 1000).toLocaleDateString()
          } · ${e.verificationPhrase}`,
        ),
      );
      row.append(
        text("span", "icon", "⌘"),
        info,
        text("span", `tag ${e.status}`, e.status),
      );
      const actions = text("div", "actions", "");
      for (
        const action of (e.status === "pending"
          ? ["approve", "revoke"]
          : e.status === "active"
          ? ["revoke"]
          : [])
      ) {
        const b = text(
          "button",
          action === "revoke" ? "danger" : "primary",
          action === "approve" ? "Approve" : "Revoke",
        );
        b.type = "button";
        b.addEventListener("click", () =>
          mutate(e, action));
        actions.append(b);
      }
      if (actions.childNodes.length) row.append(actions);
      host.append(row);
    }
    const active = items.filter((item) => item.status === "active");
    const picker = $("grant-device"), previous = picker.value;
    picker.replaceChildren();
    if (!active.length) {
      picker.append(new Option("No active devices", ""));
      picker.disabled = true;
    } else {
      picker.append(new Option("Choose a device", ""));
      for (const item of active) picker.append(new Option(item.label, item.id));
      picker.disabled = false;
      if (active.some((item) => item.id === previous)) picker.value = previous;
    }
    loadedEnrollments = active;
    refreshGrantForm();
    await loadSelectedGrantList();
  } catch (e) {
    host.replaceChildren(text("div", "empty", e.message));
  }
}
$("sign-in-button").addEventListener("click", signIn);
$("grant-protocol").addEventListener("change", refreshGrantForm);
$("grant-device").addEventListener("change", loadSelectedGrantList);
for (
  const id of [
    "grant-device",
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
