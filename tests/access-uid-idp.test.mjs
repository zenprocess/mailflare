// ZenDoo #847: staff mail SSO through Cloudflare Access with the UID OIDC identity provider.
// Signed test JWTs (good, expired, wrong AUD, wrong issuer, unknown email) against the Worker gate,
// plus the ACCESS_REQUIRED_IDP check (get-identity idp.id) and the password-login fallback flag.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import test, { after, beforeEach } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const outDir = mkdtempSync(join(root, "tests", ".tmp-access-uid-idp-"));
after(() => rmSync(outDir, { recursive: true, force: true }));

await build({
	stdin: {
		contents: [
			'export { clearAccessJwksCache } from "./src/lib/auth/access/jwt.ts";',
			'export { clearAccessIdpCache, parseIdpList, IDP_CACHE_MAX } from "./src/lib/auth/access/idp.ts";',
			'export { applyAccessGate, readAccessConfig } from "./src/lib/auth/access/gate.ts";',
			'export { getUserFromSession } from "./src/lib/auth/session.ts";',
			'export { SqliteDatabase } from "./server/runtime/sqlite-database.ts";',
			'export { applyMigrations } from "./server/runtime/migrate.ts";',
		].join("\n"),
		resolveDir: root,
		sourcefile: "access-uid-idp-entry.ts",
	},
	outfile: join(outDir, "entry.mjs"),
	bundle: true,
	platform: "node",
	format: "esm",
	target: "node22",
	tsconfig: join(root, "tsconfig.json"),
	packages: "external",
	alias: { "cloudflare:workers": "./server/runtime/cloudflare-workers.ts" },
	logLevel: "silent",
});

const {
	clearAccessJwksCache,
	clearAccessIdpCache,
	parseIdpList,
	IDP_CACHE_MAX,
	applyAccessGate,
	readAccessConfig,
	getUserFromSession,
	SqliteDatabase,
	applyMigrations,
} = await import(pathToFileURL(join(outDir, "entry.mjs")).href);

// Fake values: a test team, AUD tag and IdP ids (the UID OIDC id is only shaped like the real one).
const TEAM = "uid-test.cloudflareaccess.com";
const AUD = "aud-mail-847";
const UID_IDP = "6447f8a6-0000-4000-8000-000000000847";
const GOOGLE_IDP = "0aa11bb2-0000-4000-8000-000000000001";
const CERTS = "https://" + TEAM + "/cdn-cgi/access/certs";
const IDENTITY = "https://" + TEAM + "/cdn-cgi/access/get-identity";
const te = new TextEncoder();

const b64url = (bytes) => Buffer.from(bytes).toString("base64url");

async function makeKey(kid) {
	const pair = await crypto.subtle.generateKey(
		{ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
		true,
		["sign", "verify"],
	);
	const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
	return { kid, privateKey: pair.privateKey, jwk: { ...jwk, kid, alg: "RS256", use: "sig" } };
}

const teamKey = await makeKey("team-kid");

async function sign(payload, key = teamKey) {
	const h = b64url(te.encode(JSON.stringify({ alg: "RS256", kid: key.kid, typ: "JWT" })));
	const p = b64url(te.encode(JSON.stringify(payload)));
	const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key.privateKey, te.encode(h + "." + p)));
	return h + "." + p + "." + b64url(sig);
}

const NOW = 1_800_000_000_000;
const nowS = Math.floor(NOW / 1000);
let nonce = 0;
const claims = (extra = {}) => ({
	iss: "https://" + TEAM,
	aud: [AUD],
	sub: "sub-marius",
	email: "marius@arq.test",
	type: "app",
	identity_nonce: "nonce-" + ++nonce,
	iat: nowS - 10,
	nbf: nowS - 10,
	exp: nowS + 600,
	...extra,
});

/** Access edge stand-in: serves the certs and get-identity, recording every call. */
function accessEdge({ idp = UID_IDP, identity = {}, identityStatus = 200, identityThrows = false } = {}) {
	const edge = {
		idp,
		identity,
		identityStatus,
		identityThrows,
		identityCalls: [],
		fetcher: async (url, init = {}) => {
			if (url === CERTS) return Response.json({ keys: [teamKey.jwk] });
			assert.equal(url, IDENTITY);
			const cookie = new Headers(init.headers).get("Cookie") ?? "";
			edge.identityCalls.push(cookie);
			if (edge.identityThrows) throw new Error("network down");
			if (edge.identityStatus !== 200) return new Response("no", { status: edge.identityStatus });
			const token = /^CF_Authorization=(.+)$/.exec(cookie)?.[1];
			if (!token) return new Response("no cookie", { status: 401 });
			const payload = JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString());
			return Response.json({
				email: payload.email,
				user_uuid: payload.sub,
				idp: { id: edge.idp, type: "oidc" },
				service_token_status: false,
				...edge.identity,
			});
		},
	};
	return edge;
}

beforeEach(() => {
	clearAccessJwksCache();
	clearAccessIdpCache();
});

async function fixture(t, { vars = {}, edge = accessEdge(), now = () => NOW } = {}) {
	const database = new SqliteDatabase(":memory:");
	t.after(() => database.db.close());
	await applyMigrations(database, join(root, "drizzle/migrations"));
	const insert = database.db.prepare("INSERT INTO users (id, email, name, password_hash, role, disabled, created_at) VALUES (?, ?, ?, 'x', ?, 0, 1)");
	insert.run("u-admin", "val@arq.test", "Val", "admin");
	insert.run("u-marius", "marius@arq.test", "Marius", "user");
	const env = { DB: database, ACCESS_TEAM_DOMAIN: TEAM, ACCESS_AUD: AUD, ACCESS_REQUIRED_IDP: UID_IDP, ...vars };
	const gate = (request) => applyAccessGate(request, env, { fetcher: edge.fetcher, now });
	return { env, edge, gate };
}

function req(path, token, { html = true, method = "GET" } = {}) {
	const headers = new Headers();
	if (token) headers.set("Cf-Access-Jwt-Assertion", token);
	if (html) headers.set("Accept", "text/html");
	return new Request("https://mail.arq.test" + path, { method, headers });
}

const code = (result) => (result.kind === "response" ? result.response.headers.get("X-Mailflare-Access") : result.kind);
const status = (result) => (result.kind === "response" ? result.response.status : 200);

test("config: ACCESS_REQUIRED_IDP is parsed to a lower-case id set; unset means no IdP check", () => {
	assert.deepEqual([...parseIdpList(" 6447F8A6-AAAA, other-id ,,")], ["6447f8a6-aaaa", "other-id"]);
	assert.equal(readAccessConfig({ ACCESS_TEAM_DOMAIN: TEAM, ACCESS_AUD: AUD }).requiredIdps.size, 0);
	assert.deepEqual([...readAccessConfig({ ACCESS_TEAM_DOMAIN: TEAM, ACCESS_AUD: AUD, ACCESS_REQUIRED_IDP: UID_IDP }).requiredIdps], [UID_IDP]);
});

test("good: a UID-IdP login for an existing mailbox account gets that user's session", async (t) => {
	const { env, edge, gate } = await fixture(t);
	const token = await sign(claims({ email: "Marius@ARQ.test" }));
	const result = await gate(req("/inbox", token));
	assert.equal(result.kind, "pass");
	assert.equal(result.userId, "u-marius");
	const session = decodeURIComponent(/ep_session=([^;]+)/.exec(result.setCookie)[1]);
	assert.equal((await getUserFromSession(env, session)).email, "marius@arq.test");
	// The identity was read with the verified assertion as the Access cookie, on the configured team domain.
	assert.deepEqual(edge.identityCalls, ["CF_Authorization=" + token]);

	// Same Access login again: answered from the per-login cache, no second identity call.
	const again = await gate(req("/api/messages", token, { html: false }));
	assert.equal(again.kind, "pass");
	assert.equal(edge.identityCalls.length, 1);
});

test("expired token: 401, and the identity endpoint is never asked", async (t) => {
	const { edge, gate } = await fixture(t);
	const result = await gate(req("/inbox", await sign(claims({ exp: nowS - 120, iat: nowS - 900, nbf: nowS - 900 }))));
	assert.equal(status(result), 401);
	assert.equal(code(result), "access_expired");
	assert.equal(edge.identityCalls.length, 0);
});

test("wrong AUD: 401 access_aud", async (t) => {
	const { edge, gate } = await fixture(t);
	const result = await gate(req("/inbox", await sign(claims({ aud: ["aud-of-another-app"] }))));
	assert.equal(status(result), 401);
	assert.equal(code(result), "access_aud");
	assert.equal(edge.identityCalls.length, 0);
});

test("wrong issuer: 401 access_iss (a token from another Access team)", async (t) => {
	const { edge, gate } = await fixture(t);
	const result = await gate(req("/inbox", await sign(claims({ iss: "https://other-team.cloudflareaccess.com" }))));
	assert.equal(status(result), 401);
	assert.equal(code(result), "access_iss");
	assert.equal(edge.identityCalls.length, 0);
});

test("unknown email: a valid UID login with no mailbox account is refused (403), nothing is provisioned", async (t) => {
	const { env, gate } = await fixture(t);
	const result = await gate(req("/inbox", await sign(claims({ email: "stranger@arq.test", sub: "sub-x" }))));
	assert.equal(status(result), 403);
	assert.equal(code(result), "access_no_account");
	const count = env.DB.db.prepare("SELECT count(*) AS n FROM users WHERE lower(email) = 'stranger@arq.test'").get();
	assert.equal(count.n, 0);
});

test("another identity provider (e.g. Google) is refused with 403, even for an existing account", async (t) => {
	const { edge, gate } = await fixture(t, { edge: accessEdge({ idp: GOOGLE_IDP }) });
	const result = await gate(req("/inbox", await sign(claims())));
	assert.equal(status(result), 403);
	assert.equal(code(result), "access_idp_mismatch");
	assert.match(await result.response.text(), /organisation/);
	assert.equal(edge.identityCalls.length, 1);
});

test("identity endpoint down or failing: fail closed (401), and the outage is not cached", async (t) => {
	const edge = accessEdge({ identityStatus: 500 });
	const { gate } = await fixture(t, { edge });
	const token = await sign(claims());
	assert.equal(code(await gate(req("/inbox", token))), "access_idp_unavailable");
	edge.identityStatus = 200;
	edge.identityThrows = true;
	assert.equal(code(await gate(req("/inbox", token))), "access_idp_unavailable");
	edge.identityThrows = false;
	const recovered = await gate(req("/inbox", token));
	assert.equal(recovered.kind, "pass");
	assert.equal(edge.identityCalls.length, 3);
});

test("service-token identities and an identity whose email differs from the token are refused", async (t) => {
	const service = await fixture(t, { edge: accessEdge({ identity: { service_token_status: true } }) });
	assert.equal(code(await service.gate(req("/inbox", await sign(claims())))), "access_idp_service_token");

	clearAccessIdpCache();
	const other = await fixture(t, { edge: accessEdge({ identity: { email: "val@arq.test" } }) });
	const result = await other.gate(req("/inbox", await sign(claims())));
	assert.equal(status(result), 401);
	assert.equal(code(result), "access_idp_identity");
});

test("a decided IdP answer is cached only until the token expires, then asked again", async (t) => {
	let now = NOW;
	const { edge, gate } = await fixture(t, { now: () => now });
	const first = claims({ exp: nowS + 60 });
	assert.equal((await gate(req("/inbox", await sign(first)))).kind, "pass");
	now = NOW + 61_000;
	// Same login nonce, re-issued token with a later exp: the stale cache entry is not reused.
	const reissued = { ...first, iat: nowS + 61, nbf: nowS + 61, exp: nowS + 700 };
	assert.equal((await gate(req("/inbox", await sign(reissued)))).kind, "pass");
	assert.equal(edge.identityCalls.length, 2);
	assert.ok(IDP_CACHE_MAX >= 100);
});

test("without ACCESS_REQUIRED_IDP the gate behaves as before (no identity call)", async (t) => {
	const { edge, gate } = await fixture(t, { vars: { ACCESS_REQUIRED_IDP: "" }, edge: accessEdge({ idp: GOOGLE_IDP }) });
	assert.equal((await gate(req("/inbox", await sign(claims())))).kind, "pass");
	assert.equal(edge.identityCalls.length, 0);
});

test("password login is a flagged fallback: off by default, on with ACCESS_ALLOW_PASSWORD_LOGIN=true (still behind Access + UID)", async (t) => {
	const off = await fixture(t);
	const token = await sign(claims());
	for (const path of ["/api/auth/login", "/api/auth/password-reset"]) {
		const result = await off.gate(req(path, token, { method: "POST", html: false }));
		assert.equal(status(result), 403, path);
		assert.equal(code(result), "password_login_disabled");
	}

	clearAccessIdpCache();
	const on = await fixture(t, { vars: { ACCESS_ALLOW_PASSWORD_LOGIN: "true" } });
	assert.equal((await on.gate(req("/api/auth/login", await sign(claims()), { method: "POST", html: false }))).kind, "pass");
	// The flag never lets a non-UID login or a missing assertion through.
	assert.equal(status(await on.gate(req("/api/auth/login", null, { method: "POST", html: false }))), 401);
	clearAccessIdpCache();
	const google = await fixture(t, { vars: { ACCESS_ALLOW_PASSWORD_LOGIN: "true" }, edge: accessEdge({ idp: GOOGLE_IDP }) });
	assert.equal(code(await google.gate(req("/api/auth/login", await sign(claims()), { method: "POST", html: false }))), "access_idp_mismatch");
});
