import { digest } from "./digest.js";
const API = "/api/v1";
let csrf = null;
const $ = (id) => document.getElementById(id);
const dec = (s) =>
  Uint8Array.from(
    atob(
      s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "="),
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
          user: { id: dec(options.userId), name: "owner", displayName: "Owner" },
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
async function signIn() {
  try {
    const o = await req("/owner/sign-in/challenges", { method: "POST" });
    const a = await getAssertion(o);
    await req("/owner/sign-in/finish", {
      method: "POST",
      body: JSON.stringify({ ceremony: o.ceremony, assertion: a }),
    });
    if (!csrf) throw Error("Host did not return a CSRF token.");
    $("sign-in").hidden = true;
    $("workspace").hidden = false;
    $("sign-out").hidden = false;
    await load();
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
async function loadOverview() {
  const routes = $("reservations"), activity = $("activity");
  routes.replaceChildren();
  activity.replaceChildren();
  $("persistent-count").textContent = "—";
  const data = await req("/owner/overview");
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
      text("span", "tag", item.state),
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
      const row = text("article", "device", ""), info = text("div", "device-main", "");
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
  } catch (e) {
    host.replaceChildren(text("div", "empty", e.message));
  }
}
$("sign-in-button").addEventListener("click", signIn);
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
