/**
 * Required identity provider for Cloudflare Access sign-in (ZenDoo #847).
 *
 * The Access application token (Cf-Access-Jwt-Assertion) says who signed in, not how: it carries no
 * identity-provider claim. The Access application should already allow only the required IdP
 * (allowed_idps + a login_method policy rule); this is the Worker-side check that the identity
 * really came from it, so a mis-edited Access app (say, Google or one-time PIN re-enabled) cannot
 * sign staff into mail through another provider.
 *
 * When ACCESS_REQUIRED_IDP is set, the verified assertion is sent as the CF_Authorization cookie to
 * https://<team domain>/cdn-cgi/access/get-identity, and the returned idp.id must be one of the
 * configured IdP ids. Service-token identities and an email that differs from the token's email
 * are refused. Any failure to read the identity fails closed.
 *
 * The answer is cached per Access login (identity_nonce, else sub + iat) until the token expires, so
 * the identity endpoint is called once per login per isolate, not once per request.
 */

import { normalizeTeamDomain, type AccessClaims } from "./jwt";

export type AccessIdpFailure = "idp_mismatch" | "idp_unavailable" | "idp_service_token" | "idp_identity";
export type AccessIdpResult = { ok: true; idpId: string } | { ok: false; reason: AccessIdpFailure };

export type AccessIdpOptions = {
	teamDomain: string;
	/** Allowed Access identity-provider ids, lower case. */
	allowedIdps: Set<string>;
	fetcher?: (url: string, init?: RequestInit) => Promise<Response>;
	now?: () => number;
};

type CacheEntry = { result: AccessIdpResult; until: number };

/** Upper bound on remembered logins per isolate; the oldest entry is dropped first. */
export const IDP_CACHE_MAX = 500;
const idpCache = new Map<string, CacheEntry>();

/** Test hook: forget every cached identity-provider answer. */
export function clearAccessIdpCache(): void {
	idpCache.clear();
}

export function accessIdentityUrl(teamDomain: string): string {
	return "https://" + normalizeTeamDomain(teamDomain) + "/cdn-cgi/access/get-identity";
}

/** "6447f8a6-...,  other-id" -> lower-case id set. */
export function parseIdpList(value: string | undefined): Set<string> {
	return new Set(
		(value ?? "")
			.split(/[\s,]+/)
			.map((entry) => entry.trim().toLowerCase())
			.filter(Boolean),
	);
}

function cacheKey(claims: AccessClaims, allowed: Set<string>): string {
	const login = claims.identityNonce ? "n:" + claims.identityNonce : "s:" + claims.sub + ":" + (claims.iat ?? claims.exp);
	return login + "|" + [...allowed].sort().join(",");
}

function remember(key: string, result: AccessIdpResult, until: number): void {
	if (idpCache.size >= IDP_CACHE_MAX) {
		const oldest = idpCache.keys().next().value;
		if (oldest !== undefined) idpCache.delete(oldest);
	}
	idpCache.set(key, { result, until });
}

export async function verifyAccessIdp(assertion: string, claims: AccessClaims, options: AccessIdpOptions): Promise<AccessIdpResult> {
	const nowMs = (options.now ?? Date.now)();
	const key = cacheKey(claims, options.allowedIdps);
	const cached = idpCache.get(key);
	if (cached && nowMs < cached.until) return cached.result;
	if (cached) idpCache.delete(key);

	const fetcher = options.fetcher ?? ((url: string, init?: RequestInit) => fetch(url, init));
	let identity: Record<string, unknown>;
	try {
		const res = await fetcher(accessIdentityUrl(options.teamDomain), {
			headers: { Cookie: "CF_Authorization=" + assertion.trim(), Accept: "application/json" },
		});
		if (!res.ok) return { ok: false, reason: "idp_unavailable" };
		const body = (await res.json()) as unknown;
		if (!body || typeof body !== "object") return { ok: false, reason: "idp_unavailable" };
		identity = body as Record<string, unknown>;
	} catch {
		return { ok: false, reason: "idp_unavailable" };
	}

	// Decided answers (not outages) are cached for the token's lifetime.
	const until = claims.exp * 1000;
	const decide = (result: AccessIdpResult): AccessIdpResult => {
		remember(key, result, until);
		return result;
	};
	if (identity.service_token_status === true) return decide({ ok: false, reason: "idp_service_token" });
	if (typeof identity.email !== "string" || identity.email.trim().toLowerCase() !== claims.email.toLowerCase()) {
		return decide({ ok: false, reason: "idp_identity" });
	}
	const idp = identity.idp as { id?: unknown } | undefined;
	const idpId = idp && typeof idp === "object" && typeof idp.id === "string" ? idp.id.trim().toLowerCase() : "";
	if (!idpId || !options.allowedIdps.has(idpId)) return decide({ ok: false, reason: "idp_mismatch" });
	return decide({ ok: true, idpId });
}
