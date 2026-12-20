import { digest, enrollmentApprovalDigest, grantCreationDigest, grantDigest, routeDigest } from "./digest.js";

/**
 * @param {import('./types').Enrollment} enrollment
 * @param {import('./types').GrantSpec} grant
 * @param {import('./types').OwnerActions} actions
 */
export async function createGrant(
  enrollment,
  grant,
  { request, getAssertion },
) {
  if (enrollment.status !== "active") {
    throw Error("Only an active device can receive a grant.");
  }
  const subject = await grantCreationDigest(enrollment.id, grant);
  const action = "grant.change";
  /** @type {import('./types').CommandChallenge} */
  const challenge = await request("/owner/commands/challenges", {
    method: "POST",
    body: JSON.stringify({
      verifier: "passkey",
      action,
      subject,
      expectedRevision: enrollment.revision,
    }),
  });
  if (
    challenge.scope?.purpose !== "command" ||
    challenge.scope.action !== action ||
    challenge.scope.subject !== subject ||
    challenge.scope.expectedRevision !== enrollment.revision ||
    challenge.options?.verifier !== "passkey"
  ) {
    throw Error("Mismatched grant challenge. No grant was created.");
  }
  const assertion = await getAssertion(challenge.options);
  return await request(
    `/owner/enrollments/${encodeURIComponent(enrollment.id)}/grants`,
    {
      method: "POST",
      body: JSON.stringify({
        scope: grant.scope,
        consent: grant.consent,
        privateNetwork: grant.privateNetwork,
        persistent: grant.persistent,
        maxLifetimeSeconds: grant.maxLifetimeSeconds,
        quota: grant.quota,
        expiresAt: grant.expiresAt,
        authorization: {
          ceremony: challenge.options.ceremony,
          verifier: "passkey",
          action,
          subject,
          expectedRevision: enrollment.revision,
          assertion,
        },
      }),
    },
  );
}

/**
 * @param {import('./types').Enrollment} enrollment
 * @param {import('./types').Grant} grant
 * @param {import('./types').OwnerActions} actions
 */
export async function revokeGrant(
  enrollment,
  grant,
  { request, getAssertion },
) {
  if (
    enrollment.status !== "active" || grant.status !== "active" ||
    grant.enrollmentId !== enrollment.id
  ) {
    throw Error("Only an active grant on this active device can be revoked.");
  }
  const subject = await grantDigest(enrollment.id, grant);
  if (subject !== grant.digest) {
    throw Error("Grant details changed. Refresh before revoking.");
  }
  const action = "grant.change";
  return await signedDecision(
    enrollment,
    action,
    subject,
    `/owner/grants/${encodeURIComponent(grant.id)}/revoke`,
    request,
    getAssertion,
  );
}

/**
 * @param {import('./types').Enrollment} enrollment
 * @param {import('./types').Route} route
 * @param {"confirm" | "deny"} choice
 * @param {import('./types').OwnerActions} actions
 */
export async function decideRoute(
  enrollment,
  route,
  choice,
  { request, getAssertion },
) {
  if (
    enrollment.status !== "active" || route.enrollmentId !== enrollment.id ||
    route.status !== "awaiting" || !["confirm", "deny"].includes(choice)
  ) throw Error("Refresh the request before deciding.");
  const subject = await routeDigest(route);
  if (subject !== route.digest) {
    throw Error("Route details changed. Refresh before deciding.");
  }
  return await signedDecision(
    enrollment,
    "request." + choice,
    subject,
    `/owner/route-requests/${encodeURIComponent(route.id)}/${choice}`,
    request,
    getAssertion,
  );
}

/**
 * @param {import('./types').Enrollment} enrollment
 * @param {import('./types').GrantSpec[]} initialGrants
 * @param {import('./types').OwnerActions & { signal?: AbortSignal, beforeSubmit?: () => void, extendAccess?: boolean, trustedHttp?: import('./types').TrustedHttp }} actions
 */
export async function approveEnrollment(
  enrollment,
  initialGrants,
  { request, getAssertion, signal, beforeSubmit, extendAccess = false, trustedHttp },
) {
  if (enrollment.status !== (extendAccess ? "active" : "pending") || (extendAccess && !initialGrants.length && !trustedHttp) || initialGrants.length > 16) {
    throw Error("Check device status and select up to 16 scopes.");
  }
  const subject = await enrollmentApprovalDigest(enrollment, initialGrants, extendAccess, trustedHttp);
  return await signedDecision(
    enrollment,
    "enrollment.approve",
    subject,
    `/owner/enrollments/${encodeURIComponent(enrollment.id)}/approve`,
    request,
    getAssertion,
    { signal, beforeSubmit, fields: {
      ...(extendAccess ? {extendAccess} : {}),
      ...(initialGrants.length ? {initialGrants} : {}),
      ...(trustedHttp ? {trustedHttp} : {}),
    } },
  );
}

/**
 * @param {import('./types').Enrollment} enrollment
 * @param {import('./types').OwnerActions} actions
 */
export async function revokeEnrollment(enrollment, { request, getAssertion }) {
  return await signedDecision(
    enrollment,
    "enrollment.revoke",
    await digest(enrollment),
    `/owner/enrollments/${encodeURIComponent(enrollment.id)}/revoke`,
    request,
    getAssertion,
  );
}

/**
 * @param {import('./types').Enrollment} enrollment
 * @param {string} action
 * @param {string} subject
 * @param {string} path
 * @param {import('./types').RequestFn} request
 * @param {import('./types').OwnerActions["getAssertion"]} getAssertion
 * @param {{ signal?: AbortSignal, beforeSubmit?: () => void, fields?: { trustedHttp?: import('./types').TrustedHttp, extendAccess?: boolean, initialGrants?: import('./types').GrantSpec[] } }} [options]
 */
async function signedDecision(
  enrollment,
  action,
  subject,
  path,
  request,
  getAssertion,
  { signal, beforeSubmit, fields = {} } = {},
) {
  signal?.throwIfAborted();
  /** @type {import('./types').CommandChallenge} */
  const challenge = await request("/owner/commands/challenges", {
    method: "POST",
    signal,
    body: JSON.stringify({
      verifier: "passkey",
      action,
      subject,
      expectedRevision: enrollment.revision,
    }),
  });
  if (
    challenge.scope?.purpose !== "command" ||
    challenge.scope.action !== action ||
    challenge.scope.subject !== subject ||
    challenge.scope.expectedRevision !== enrollment.revision ||
    challenge.options?.verifier !== "passkey"
  ) {
    throw Error("Mismatched command challenge. No action was taken.");
  }
  signal?.throwIfAborted();
  const assertion = await getAssertion(challenge.options, signal);
  signal?.throwIfAborted();
  beforeSubmit?.();
  return await request(path, {
    method: "POST",
    body: JSON.stringify({
      ceremony: challenge.options.ceremony,
      verifier: "passkey",
      action,
      subject,
      expectedRevision: enrollment.revision,
      assertion,
      ...fields,
    }),
  });
}

/**
 * @param {import('./types').RequestFn} request
 * @param {(state: import('./types').GrantListState) => void} publish
 */
export function createGrantListLoader(request, publish) {
  let generation = 0;
  const empty = (enrollmentId = "") => ({
    enrollmentId,
    grants: [],
    loading: false,
    error: "",
  });
  return {
    clear() {
      generation++;
      publish(empty());
    },
    /** @param {string} enrollmentId */
    async load(enrollmentId) {
      const current = ++generation;
      if (!enrollmentId) {
        publish(empty());
        return;
      }
      publish({ ...empty(enrollmentId), loading: true });
      try {
        const grants = await request(
          `/owner/enrollments/${encodeURIComponent(enrollmentId)}/grants`,
        );
        if (current !== generation) return;
        if (
          !Array.isArray(grants) ||
          grants.some((grant) =>
            grant.enrollmentId !== enrollmentId || grant.status !== "active"
          )
        ) {
          throw Error("Host returned an invalid active grant list.");
        }
        publish({ enrollmentId, grants, loading: false, error: "" });
      } catch (error) {
        if (current !== generation) return;
        publish({
          ...empty(enrollmentId),
          error: (error instanceof Error && error.message) || "Could not load active grants.",
        });
      }
    },
  };
}

/**
 * Authorize registering an additional owner passkey using an existing passkey.
 * @param {string} digest
 * @param {number} revision
 * @param {import('./types').OwnerActions} actions
 */
export async function requestAddPasskeyOptions(digest, revision, { request, getAssertion }) {
  const action = "passkey.register";
  /** @type {import('./types').CommandChallenge} */
  const challenge = await request("/owner/commands/challenges", {
    method: "POST",
    body: JSON.stringify({
      verifier: "passkey",
      action,
      subject: digest,
      expectedRevision: revision,
    }),
  });
  if (
    challenge.scope?.purpose !== "command" ||
    challenge.scope.action !== action ||
    challenge.scope.subject !== digest ||
    challenge.scope.expectedRevision !== revision ||
    challenge.options?.verifier !== "passkey"
  ) {
    throw Error("Mismatched passkey registration challenge.");
  }
  const assertion = await getAssertion(challenge.options);
  return await request("/owner/passkeys/add/options", {
    method: "POST",
    body: JSON.stringify({
      ceremony: challenge.options.ceremony,
      verifier: "passkey",
      action,
      subject: digest,
      expectedRevision: revision,
      assertion,
    }),
  });
}

/**
 * Remove an owner passkey using an existing passkey authorization.
 * @param {string} credentialId
 * @param {string} digest
 * @param {number} revision
 * @param {import('./types').OwnerActions} actions
 */
export async function removePasskey(credentialId, digest, revision, { request, getAssertion }) {
  const action = "passkey.remove";
  /** @type {import('./types').CommandChallenge} */
  const challenge = await request("/owner/commands/challenges", {
    method: "POST",
    body: JSON.stringify({
      verifier: "passkey",
      action,
      subject: digest,
      expectedRevision: revision,
    }),
  });
  if (
    challenge.scope?.purpose !== "command" ||
    challenge.scope.action !== action ||
    challenge.scope.subject !== digest ||
    challenge.scope.expectedRevision !== revision ||
    challenge.options?.verifier !== "passkey"
  ) {
    throw Error("Mismatched passkey removal challenge.");
  }
  const assertion = await getAssertion(challenge.options);
  return await request(
    `/owner/passkeys/${encodeURIComponent(credentialId)}/remove`,
    {
      method: "POST",
      body: JSON.stringify({
        ceremony: challenge.options.ceremony,
        verifier: "passkey",
        action,
        subject: digest,
        expectedRevision: revision,
        assertion,
      }),
    },
  );
}
