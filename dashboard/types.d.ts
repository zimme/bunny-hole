// Browser-side contracts for the signed commands in docs/rfcs/control.openapi.yaml.
// These are type-checker inputs only. The Rust host serves the original ES modules.
export type Enrollment = {
  activeGrants?: number;
  pendingRequests?: number;
  id: string;
  revision: number;
  status: "pending" | "active" | "revoked" | "expired";
  label: string;
  verificationPhrase: string;
  devicePublicKey: string;
  createdAt: number;
  expiresAt: number | null;
};

export type Scope =
  | { protocol: "http"; hostname: string }
  | { protocol: "tcp" | "udp"; ports: { first: number; last: number } };

export type GrantSpec = {
  scope: Scope;
  consent: "confirm" | "automatic";
  privateNetwork: boolean;
  persistent: boolean;
  maxLifetimeSeconds: number;
  quota: number;
  expiresAt: number;
};

export type TrustedHttp = {zone:string; maxLifetimeSeconds:number; expiresAt:number; quota:number};
export type GrantTerms = Omit<GrantSpec, "scope"> & {scope: Scope | {protocol:"http-dynamic";zone:string}};
export type Grant = GrantTerms & {
  id: string;
  enrollmentId: string;
  digest: string;
  revision: number;
  status: "active" | "expired" | "revoked";
};

export type Suggestions = { trustedHttpZone?: string | null; truncated?: boolean; http: string[]; tcp: number[]; udp: number[] };
export type GrantListState = {
  enrollmentId: string;
  grants: Grant[];
  loading: boolean;
  error: string;
};

export type Route = {
  id: string;
  enrollmentId: string;
  grantId: string;
  digest: string;
  public: { protocol: "http"; hostname: string } | { protocol: "tcp" | "udp"; port: number };
  destination: {
    address: string;
    port: number;
    scheme: "http" | "https" | "tcp" | "udp";
    trustRootSha256?: string;
    serverName?: string;
  };
  privateNetwork: boolean;
  persistent: boolean;
  lifetimeSeconds: number;
  expiresAt: number;
  policyRevision: number;
  confirmBy: number | null;
  status: "awaiting" | "approved" | "released" | "expired" | "revoked" | "denied";
  createdAt: number;
  operationId: string;
};

export type PasskeyOptions = {
  ceremony: string;
  verifier: "passkey";
  challenge: string;
  rpId: string;
  allowCredentials: string[];
  timeoutMs: number;
};

export type RequestFn = <T>(path: string, init?: RequestInit) => Promise<T>;
export type OwnerActions = {
  request: RequestFn;
  getAssertion: (options: PasskeyOptions, signal?: AbortSignal) => Promise<unknown>;
};
export type CommandChallenge = {
  scope: {purpose: "command"; action: string; subject: string; expectedRevision: number};
  options: PasskeyOptions;
};

export type Approval = {
  dynamicZone?: string;
  enrollment: Enrollment;
  choices: {input: HTMLInputElement; scope: Scope}[];
  controller: AbortController | null;
  committing: boolean;
};

export type Controls = {
  "approval-dynamic": HTMLElementTagNameMap["input"];
  "approval-trusted": HTMLElementTagNameMap["button"];
  "approval-restricted": HTMLElementTagNameMap["button"];
  "extend-access": HTMLElementTagNameMap["button"];
  "sign-out": HTMLElementTagNameMap["button"];
  "sign-in-button": HTMLElementTagNameMap["button"];
  "registration": HTMLElementTagNameMap["details"];
  "challenge-button": HTMLElementTagNameMap["button"];
  "copy-challenge": HTMLElementTagNameMap["button"];
  "copy-challenge-tip": HTMLElementTagNameMap["span"];
  "copy-owner-cmd": HTMLElementTagNameMap["button"];
  "copy-owner-cmd-tip": HTMLElementTagNameMap["span"];
  "registration-challenge": HTMLElementTagNameMap["textarea"];
  "registration-form": HTMLElementTagNameMap["form"];
  "signature-status": HTMLElementTagNameMap["p"];
  "owner-signature": HTMLElementTagNameMap["input"];
  "refresh": HTMLElementTagNameMap["button"];
  "passkeys-section": HTMLElementTagNameMap["details"];
  "passkeys-message": HTMLElementTagNameMap["p"];
  "passkey-list": HTMLElementTagNameMap["div"];
  "add-passkey-button": HTMLElementTagNameMap["button"];
  "advanced-grant": HTMLElementTagNameMap["details"];
  "grant-form": HTMLElementTagNameMap["form"];
  "grant-protocol": HTMLElementTagNameMap["select"];
  "grant-host": HTMLElementTagNameMap["input"];
  "grant-port-first": HTMLElementTagNameMap["input"];
  "grant-port-last": HTMLElementTagNameMap["input"];
  "grant-consent": HTMLElementTagNameMap["select"];
  "grant-expiry": HTMLElementTagNameMap["select"];
  "grant-route-lifetime": HTMLElementTagNameMap["select"];
  "grant-quota": HTMLElementTagNameMap["input"];
  "grant-private": HTMLElementTagNameMap["input"];
  "grant-persistent": HTMLElementTagNameMap["input"];
  "grant-submit": HTMLElementTagNameMap["button"];
  "approval-dialog": HTMLElementTagNameMap["dialog"];
  "approval-form": HTMLElementTagNameMap["form"];
  "approval-fields": HTMLElementTagNameMap["fieldset"];
  "approval-verified": HTMLElementTagNameMap["input"];
  "approval-host": HTMLElementTagNameMap["input"];
  "approval-add-host": HTMLElementTagNameMap["button"];
  "approval-identity-only": HTMLElementTagNameMap["input"];
  "approval-persistent": HTMLElementTagNameMap["input"];
  "approval-confirm": HTMLElementTagNameMap["input"];
  "approval-advanced": HTMLElementTagNameMap["details"];
  "approval-expiry": HTMLElementTagNameMap["select"];
  "approval-lifetime": HTMLElementTagNameMap["select"];
  "approval-quota": HTMLElementTagNameMap["input"];
  "approval-cancel": HTMLElementTagNameMap["button"];
  "approval-submit": HTMLElementTagNameMap["button"];
};
