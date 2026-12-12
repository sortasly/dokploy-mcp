import {
	AccessDeniedError,
	InvalidRequestError,
	OAuthError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import type { McpScope } from "../types.ts";
import {
	authorizationRedirect,
	authorizeSubject,
	beginAuthorization,
	resumeAuthorization,
	singleParameters,
} from "./authorization.ts";
import { resolveClient } from "./clients.ts";
import { AUTHORIZATION_TTL_MS, type OAuthConfiguration } from "./config.ts";
import { formParameters, OAuthBrowserError } from "./http.ts";
import {
	appendCookie,
	clearCookie,
	generateCsrfToken,
	getCookie,
	redirectResponse,
	sessionCookieName,
	type UserSession,
	verifyCsrfToken,
} from "./session.ts";
import type { OAuthTokens } from "./tokens.ts";
import {
	escapeHtml,
	oauthHandoffPage,
	oauthPage,
	scopeLabels,
} from "./views.ts";

export interface BrowserOptions {
	clock?: () => Date;
	checkSubject: (userId: string) => Promise<boolean> | boolean;
}

export function oauthBrowserCookieName(config: OAuthConfiguration): string {
	return config.production
		? "__Host-dokploy_mcp_oauth_v2"
		: "dokploy_mcp_oauth_v2";
}

function browserCookieOptions(
	config: OAuthConfiguration,
	maxAge = AUTHORIZATION_TTL_MS / 1_000,
) {
	return {
		httpOnly: true,
		secure: config.production,
		sameSite: "lax" as const,
		path: "/",
		maxAge,
	};
}

function loginRedirect(
	config: OAuthConfiguration,
	returnPath: string,
): Response {
	const url = new URL("/auth/discord/login", config.issuer);
	url.searchParams.set("state", returnPath);
	return redirectResponse(url, 303);
}

function requireBrowserPost(
	request: Request,
	config: OAuthConfiguration,
	secret: string,
	csrf: string | undefined,
): void {
	if (
		request.method !== "POST" ||
		request.headers.get("origin") !== config.issuer
	) {
		throw new OAuthBrowserError("origin_mismatch");
	}
	if (!verifyCsrfToken(secret, csrf, AUTHORIZATION_TTL_MS)) {
		throw new OAuthBrowserError("csrf_invalid");
	}
}

/**
 * Discord login establishes identity; an explicit, browser-bound POST grants MCP access.
 */
export async function authorizationHandler(
	request: Request,
	service: OAuthTokens,
	getSession: () => Promise<UserSession | null>,
	options: BrowserOptions,
): Promise<Response> {
	if (request.method !== "GET" && request.method !== "POST") {
		return new Response(null, {
			status: 405,
			headers: { Allow: "GET, POST" },
		});
	}
	const config = service.config;
	const clock = options.clock ?? (() => new Date());
	const url = new URL(request.url);
	if (url.search.length > 8_192) {
		throw new InvalidRequestError("Authorisation request is too large.");
	}
	const params =
		request.method === "POST"
			? await formParameters(request)
			: singleParameters(url.searchParams);
	if (request.method === "POST" && url.search) {
		throw new InvalidRequestError("Unexpected approval parameters.");
	}
	if (!params.transaction) {
		if (request.method !== "GET") {
			throw new InvalidRequestError("A browser transaction is required.");
		}
		try {
			const started = await beginAuthorization(
				params,
				config,
				service.store,
				clock(),
			);
			const continuation = new URL("/auth/mcp/login", config.issuer);
			continuation.searchParams.set("transaction", started.transaction);
			const response = redirectResponse(continuation, 303);
			appendCookie(
				response,
				oauthBrowserCookieName(config),
				`${started.transaction}.${started.browser}`,
				browserCookieOptions(config),
			);
			return response;
		} catch (error) {
			// Invalid client or redirect pairs must never send the browser to caller input.
			if (
				error instanceof OAuthError &&
				params.client_id &&
				params.redirect_uri
			) {
				try {
					const client = await resolveClient(
						config,
						service.store,
						params.client_id,
						clock(),
					);
					if (client.redirectUris.includes(params.redirect_uri)) {
						return redirectResponse(
							authorizationRedirect(
								{
									redirectUri: params.redirect_uri,
									state: params.state ?? null,
								},
								config,
								error.toResponseObject(),
							),
							303,
						);
					}
				} catch {
					// Fall through and surface the original OAuth error directly.
				}
			}
			throw error;
		}
	}

	const allowedFields =
		request.method === "POST"
			? ["transaction", "csrf", "decision"]
			: ["transaction"];
	if (Object.keys(params).some((key) => !allowedFields.includes(key))) {
		throw new InvalidRequestError("Unexpected approval parameters.");
	}

	const cookie = getCookie(request, oauthBrowserCookieName(config)) ?? "";
	const [transaction, browser, extra] = cookie.split(".");
	if (transaction !== params.transaction || extra !== undefined) {
		return oauthPage(
			"Approval no longer available",
			"<h1>Approval no longer available</h1><p>Check whether Dokploy MCP connected in your client. If it did not, start a new connection there rather than resubmitting this page.</p>",
			400,
		);
	}

	const row = await resumeAuthorization(
		params.transaction,
		browser ?? "",
		config,
		service.store,
		clock(),
	);

	const session = await getSession();
	if (!session) {
		if (request.method === "POST") {
			throw new AccessDeniedError("Sign in again before approving access.");
		}
		return loginRedirect(
			config,
			`/auth/mcp/login?transaction=${encodeURIComponent(params.transaction)}`,
		);
	}

	if (!(await options.checkSubject(session.userId))) {
		return oauthPage(
			"Access restricted",
			"<h1>Access restricted</h1><p>Your Discord account is not on the allowlist for this Dokploy MCP server.</p>",
			403,
		);
	}

	const csrfSecret = `${transaction}:${browser}:${session.userId}`;
	if (request.method === "GET") {
		const client = await resolveClient(
			config,
			service.store,
			row.clientId,
			clock(),
		);
		const destination = new URL(row.redirectUri);
		const scopesHtml = row.scopes
			.map((scope) => `<li>${escapeHtml(scopeLabels[scope as McpScope])}</li>`)
			.join("");
		const csrfToken = generateCsrfToken(csrfSecret, AUTHORIZATION_TTL_MS);
		return oauthPage(
			"Connect to Dokploy MCP",
			`<h1>Connect ${escapeHtml(client.name)} to Dokploy MCP?</h1><p>Signed in as <strong>${escapeHtml(session.displayName ?? session.username)}</strong>.</p><p>Return to <strong>${escapeHtml(destination.host)}</strong>.</p><p class="muted">${escapeHtml(row.redirectUri)}</p><p>This client will be allowed to:</p><ul>${scopesHtml}</ul><p class="muted">You can disconnect linked clients at any time.</p><form id="mcp-approval" method="post" action="/auth/mcp/login"><input type="hidden" name="transaction" value="${escapeHtml(params.transaction)}"><input type="hidden" name="csrf" value="${escapeHtml(csrfToken)}"><button name="decision" value="allow" type="submit">Allow access</button><button name="decision" value="deny" type="submit">Cancel</button><p id="mcp-approval-status" class="approval-status muted" role="status"></p></form><p class="muted"><a href="/auth/mcp/connections">Manage connections</a></p>`,
			200,
			true,
		);
	}

	requireBrowserPost(request, config, csrfSecret, params.csrf);
	let redirect: URL;
	if (params.decision === "deny") {
		if (
			!(await service.store.denyAuthorization(
				row.idHash,
				row.browserHash,
				clock(),
			))
		) {
			throw new InvalidRequestError("This request was already completed.");
		}
		redirect = authorizationRedirect(row, config, {
			error: "access_denied",
			error_description: "Access was declined.",
		});
	} else if (params.decision === "allow") {
		try {
			redirect = await authorizeSubject(
				row,
				session.userId,
				config,
				service.store,
				options.checkSubject,
				clock(),
			);
		} catch (error) {
			if (!(error instanceof AccessDeniedError)) {
				throw error;
			}
			redirect = authorizationRedirect(row, config, error.toResponseObject());
		}
	} else {
		throw new InvalidRequestError("Choose whether to allow access.");
	}

	const response = oauthHandoffPage(redirect);
	clearCookie(response, oauthBrowserCookieName(config), config.production);
	return response;
}

/**
 * Revoking access remains possible for a signed-in user even if their Discord ID
 * was later removed from the allowlist.
 */
export async function connectionsHandler(
	request: Request,
	service: OAuthTokens,
	getSession: () => Promise<UserSession | null>,
	clock: () => Date = () => new Date(),
): Promise<Response> {
	if (request.method !== "GET" && request.method !== "POST") {
		return new Response(null, {
			status: 405,
			headers: { Allow: "GET, POST" },
		});
	}
	const config = service.config;
	const session = await getSession();
	if (!session) {
		return request.method === "GET"
			? loginRedirect(config, "/auth/mcp/connections")
			: Response.json({ error: "Login required" }, { status: 401 });
	}
	const sessionCookie = getCookie(
		request,
		sessionCookieName(config.production),
	);
	if (!sessionCookie) {
		throw new AccessDeniedError("A browser session is required.");
	}
	const secret = `${sessionCookie}:mcp-disconnect:${session.userId}`;
	if (request.method === "GET") {
		const csrfToken = generateCsrfToken(secret, AUTHORIZATION_TTL_MS);
		return oauthPage(
			"MCP connections",
			`<h1>MCP connections</h1><p>Disconnect all OAuth clients linked to Dokploy MCP for <strong>${escapeHtml(session.displayName ?? session.username)}</strong>.</p><form method="post" action="/auth/mcp/connections"><input type="hidden" name="csrf" value="${escapeHtml(csrfToken)}"><button type="submit" name="decision" value="revoke">Disconnect all clients</button></form><p class="muted">To reconnect later, start a new connection in your MCP client.</p>`,
		);
	}
	const params = await formParameters(request);
	if (
		Object.keys(params).some((key) => !["csrf", "decision"].includes(key)) ||
		params.decision !== "revoke"
	) {
		throw new InvalidRequestError("Invalid disconnect request.");
	}
	requireBrowserPost(request, config, secret, params.csrf);
	await service.store.revokeSubject(session.userId, config, clock());
	return oauthPage(
		"Clients disconnected",
		"<h1>Clients disconnected</h1><p>All OAuth access to Dokploy MCP has been revoked for your account. You can close this page.</p>",
	);
}
