import {
	AccessDeniedError,
	InvalidRequestError,
	InvalidTargetError,
	UnsupportedResponseTypeError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { resolveClient } from "./clients.ts";
import {
	AUTHORIZATION_TTL_MS,
	CODE_TTL_MS,
	type OAuthConfiguration,
	validatedScopes,
} from "./config.ts";
import { credential, digest, isCredential } from "./credentials.ts";
import type { Authorization, OAuthStore } from "./types.ts";

export function singleParameters(
	params: URLSearchParams,
): Record<string, string> {
	const result: Record<string, string> = {};
	for (const [key, value] of params) {
		if (
			Object.hasOwn(result, key) ||
			key.length > 100 ||
			value.length > 2_048
		) {
			throw new InvalidRequestError("Invalid or repeated OAuth parameter.");
		}
		Object.defineProperty(result, key, { value, enumerable: true });
	}
	return result;
}

export async function validateBinding(
	params: Record<string, string>,
	config: OAuthConfiguration,
	store: OAuthStore,
	now: Date,
	redirectRequired = true,
	resourceRequired = true,
) {
	const client = await resolveClient(
		config,
		store,
		params.client_id ?? "",
		now,
	);
	if (
		redirectRequired &&
		(!params.redirect_uri || !client.redirectUris.includes(params.redirect_uri))
	) {
		throw new InvalidRequestError("Redirect URI is not approved.");
	}
	if (
		(resourceRequired || params.resource !== undefined) &&
		params.resource !== config.resource
	) {
		throw new InvalidTargetError("Resource is not approved.");
	}
	return client;
}

export async function beginAuthorization(
	params: Record<string, string>,
	config: OAuthConfiguration,
	store: OAuthStore,
	now: Date,
) {
	const client = await validateBinding(params, config, store, now);
	if (params.response_type !== "code") {
		throw new UnsupportedResponseTypeError(
			"Only authorisation codes are supported.",
		);
	}
	if (params.response_mode !== undefined && params.response_mode !== "query") {
		throw new InvalidRequestError("Only query responses are supported.");
	}
	if (
		params.code_challenge_method !== "S256" ||
		!/^[A-Za-z0-9_-]{43}$/.test(params.code_challenge ?? "")
	) {
		throw new InvalidRequestError("S256 PKCE is required.");
	}
	const allowedScopes = config.approvedScopes.filter((scope) =>
		client.scopes.includes(scope),
	);
	const scopes = validatedScopes(
		params.scope ?? allowedScopes.join(" "),
		allowedScopes,
	);
	const transaction = credential("tx");
	const browser = credential("browser");
	await store.createAuthorization({
		idHash: digest(transaction),
		browserHash: digest(browser),
		issuer: config.issuer,
		clientId: client.id,
		redirectUri: params.redirect_uri!,
		resource: config.resource,
		scopes,
		state: params.state ?? null,
		challenge: params.code_challenge!,
		createdAt: now,
		expiresAt: new Date(now.getTime() + AUTHORIZATION_TTL_MS),
		subjectId: null,
		codeHash: null,
		codeExpiresAt: null,
		consumedAt: null,
		grantId: null,
	});
	return { transaction, browser };
}

export async function resumeAuthorization(
	transaction: string,
	browser: string,
	config: OAuthConfiguration,
	store: OAuthStore,
	now: Date,
): Promise<Authorization> {
	if (!isCredential(transaction, "tx") || !isCredential(browser, "browser")) {
		throw new InvalidRequestError("Invalid browser transaction.");
	}
	const row = await store.getAuthorization(digest(transaction));
	if (
		!row ||
		row.browserHash !== digest(browser) ||
		row.expiresAt <= now ||
		row.codeHash ||
		row.consumedAt ||
		row.issuer !== config.issuer ||
		row.resource !== config.resource
	) {
		throw new InvalidRequestError("Browser transaction is unavailable.");
	}
	const client = await validateBinding(
		{
			client_id: row.clientId,
			redirect_uri: row.redirectUri,
			resource: row.resource,
		},
		config,
		store,
		now,
	);
	validatedScopes(
		row.scopes.join(" "),
		config.approvedScopes.filter((scope) => client.scopes.includes(scope)),
	);
	return row;
}

export async function authorizeSubject(
	row: Authorization,
	subjectId: string,
	config: OAuthConfiguration,
	store: OAuthStore,
	checkSubject: (subjectId: string) => Promise<boolean> | boolean,
	now: Date,
): Promise<URL> {
	if (!(await checkSubject(subjectId))) {
		throw new AccessDeniedError(
			"Current allowlisted Discord access is required.",
		);
	}
	await validateBinding(
		{
			client_id: row.clientId,
			redirect_uri: row.redirectUri,
			resource: row.resource,
		},
		config,
		store,
		now,
	);
	const code = credential("code");
	const expires = new Date(
		Math.min(row.expiresAt.getTime(), now.getTime() + CODE_TTL_MS),
	);
	if (
		!(await store.issueCode(
			row.idHash,
			row.browserHash,
			subjectId,
			digest(code),
			expires,
			now,
		))
	) {
		throw new InvalidRequestError("Browser transaction was already completed.");
	}
	return authorizationRedirect(row, config, { code });
}

/**
 * Only callers with a validated redirect and bound browser transaction may redirect.
 */
export function authorizationRedirect(
	row: Pick<Authorization, "redirectUri" | "state">,
	config: OAuthConfiguration,
	values: Record<string, string>,
): URL {
	const url = new URL(row.redirectUri);
	for (const [key, value] of Object.entries(values)) {
		url.searchParams.set(key, value);
	}
	if (row.state !== null) {
		url.searchParams.set("state", row.state);
	}
	url.searchParams.set("iss", config.issuer);
	return url;
}
