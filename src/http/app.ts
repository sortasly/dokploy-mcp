import type { AuthInfo } from "@modelcontextprotocol/sdk/server/auth/types.js";
import type { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { type AnyElysia, Elysia } from "elysia";
import { redactSecretsInText } from "../client/redact.ts";
import { createLogger } from "../logger.ts";
import {
	createMcpServer,
	type DeniedChallengeRecord,
	type McpAuthExtra,
} from "../mcp/server.ts";
import { authorizationHandler, connectionsHandler } from "../oauth/browser.ts";
import {
	type HttpAuthConfig,
	loadHttpAuthConfig,
	parseAllowedUserIds,
} from "../oauth/config.ts";
import {
	discordCallbackHandler,
	discordLoginHandler,
	discordLogoutHandler,
} from "../oauth/discord.ts";
import {
	oauthResponse,
	oauthRoute,
	registrationHandler,
	revocationHandler,
	tokenHandler,
} from "../oauth/http.ts";
import {
	authorizationServerMetadata,
	protectedResourceMetadata,
} from "../oauth/metadata.ts";
import {
	getCookie,
	sessionCookieName,
	verifySession,
} from "../oauth/session.ts";
import { SqliteOAuthStore } from "../oauth/store.ts";
import { OAuthTokens } from "../oauth/tokens.ts";
import type { OAuthStore } from "../oauth/types.ts";
import type { DokployHttpClient, McpPrincipal } from "../types.ts";
import {
	authenticateMcp,
	mcpChallenge,
	privateMcpResponse,
} from "./security.ts";

const logger = createLogger("MCP-HTTP");

export const MAX_MCP_SESSIONS = 256;
export const MCP_SESSION_IDLE_TTL_MS = 30 * 60 * 1_000;
const MAX_MCP_REQUEST_BODY_BYTES = 36 * 1024 * 1024;

interface SessionOwner {
	mode: McpPrincipal["mode"];
	userId: string;
	grantId: string | null;
}

interface McpSessionEntry {
	id: string;
	owner: SessionOwner;
	transport: WebStandardStreamableHTTPServerTransport;
	server: Server;
	lastSeenAt: number;
}

export interface CreateHttpAppOptions {
	env?: Record<string, string | undefined>;
	client?: DokployHttpClient;
	store?: OAuthStore;
	fetchFn?: typeof fetch;
	checkSubject?: (userId: string) => Promise<boolean> | boolean;
	clock?: () => Date;
	maxSessions?: number;
	sessionIdleTtlMs?: number;
}

export interface HttpAppRuntime {
	app: AnyElysia;
	config: HttpAuthConfig;
	store: OAuthStore | null;
	init: () => Promise<void>;
	close: () => Promise<void>;
}

function ownerFromPrincipal(principal: McpPrincipal): SessionOwner {
	return {
		mode: principal.mode,
		userId: principal.userId,
		grantId: principal.mode === "oauth" ? principal.grantId : null,
	};
}

function sameSessionOwner(left: SessionOwner, right: SessionOwner): boolean {
	return (
		left.mode === right.mode &&
		left.userId === right.userId &&
		left.grantId === right.grantId
	);
}

function sessionNotFoundResponse(): Response {
	return Response.json(
		{
			jsonrpc: "2.0",
			error: {
				code: -32001,
				message: "Session not found",
			},
			id: null,
		},
		{ status: 404 },
	);
}

function oauthDisabledResponse(): Response {
	return oauthResponse(
		Response.json({ error: "OAuth is disabled" }, { status: 404 }),
	);
}

export function createHttpApp(
	options: CreateHttpAppOptions = {},
): HttpAppRuntime {
	const env = options.env ?? Bun.env;
	const clock = options.clock ?? (() => new Date());
	const maxSessions = options.maxSessions ?? MAX_MCP_SESSIONS;
	const sessionIdleTtlMs = options.sessionIdleTtlMs ?? MCP_SESSION_IDLE_TTL_MS;
	const config = loadHttpAuthConfig(env);

	const checkSubject =
		options.checkSubject ??
		((userId: string): boolean => {
			const liveAllowed = parseAllowedUserIds(env.DISCORD_ALLOWED_USER_IDS);
			return liveAllowed !== null && liveAllowed.includes(userId);
		});

	const ownedStore =
		config.oauth && !options.store
			? new SqliteOAuthStore(config.oauth.dbPath, clock)
			: null;
	const store: OAuthStore | null = config.oauth
		? (options.store ?? ownedStore)
		: null;
	const tokens: OAuthTokens | null =
		config.oauth && store
			? new OAuthTokens(config.oauth, store, checkSubject, clock)
			: null;

	const sessions = new Map<string, McpSessionEntry>();

	async function closeSessionEntry(entry: McpSessionEntry): Promise<void> {
		sessions.delete(entry.id);
		await entry.transport.close().catch(() => undefined);
		await entry.server.close().catch(() => undefined);
	}

	async function removeSessionById(sessionId: string): Promise<void> {
		const entry = sessions.get(sessionId);
		if (!entry) {
			return;
		}
		await closeSessionEntry(entry);
	}

	async function pruneExpiredSessions(nowMs: number): Promise<void> {
		const expired: McpSessionEntry[] = [];
		for (const entry of sessions.values()) {
			if (nowMs - entry.lastSeenAt > sessionIdleTtlMs) {
				expired.push(entry);
			}
		}
		for (const entry of expired) {
			await closeSessionEntry(entry);
		}
	}

	async function registerSession(
		sessionId: string,
		owner: SessionOwner,
		transport: WebStandardStreamableHTTPServerTransport,
		server: Server,
	): Promise<void> {
		const nowMs = clock().getTime();
		await pruneExpiredSessions(nowMs);
		while (sessions.size >= maxSessions) {
			let oldest: McpSessionEntry | undefined;
			for (const entry of sessions.values()) {
				if (!oldest || entry.lastSeenAt < oldest.lastSeenAt) {
					oldest = entry;
				}
			}
			if (!oldest) {
				break;
			}
			await closeSessionEntry(oldest);
		}
		sessions.set(sessionId, {
			id: sessionId,
			owner,
			transport,
			server,
			lastSeenAt: nowMs,
		});
	}

	async function postProcessMcpResponse(
		response: Response,
		suppliedToken: string,
		deniedChallenge: DeniedChallengeRecord | undefined,
	): Promise<Response> {
		const contentType = response.headers.get("content-type") ?? "";
		if (!contentType.includes("application/json")) {
			return privateMcpResponse(response);
		}
		let text = await response.text();
		if (suppliedToken && text.includes(suppliedToken)) {
			text = redactSecretsInText(text, [suppliedToken]);
		}
		const headers = new Headers(response.headers);
		headers.delete("Content-Length");
		let status = response.status;
		if (deniedChallenge) {
			status = deniedChallenge.status;
			headers.set("WWW-Authenticate", deniedChallenge.header);
		}
		return privateMcpResponse(new Response(text, { status, headers }));
	}

	async function handleMcpRequest(request: Request): Promise<Response> {
		const principal = await authenticateMcp(
			request,
			config,
			tokens ? (value) => tokens.verifyAccess(value) : undefined,
		);
		if (principal instanceof Response) {
			return privateMcpResponse(principal);
		}

		if (
			request.method !== "GET" &&
			request.method !== "POST" &&
			request.method !== "DELETE"
		) {
			return privateMcpResponse(
				new Response(null, {
					status: 405,
					headers: { Allow: "GET, POST, DELETE" },
				}),
			);
		}

		const nowMs = clock().getTime();
		await pruneExpiredSessions(nowMs);

		const suppliedToken = request.headers
			.get("authorization")
			?.startsWith("Bearer ")
			? (request.headers.get("authorization")?.slice(7) ?? "")
			: "";
		const owner = ownerFromPrincipal(principal);
		let deniedChallenge: DeniedChallengeRecord | undefined;

		const authExtra: McpAuthExtra = {
			resolvePrincipal: async () => {
				if (principal.mode !== "oauth" || !tokens) {
					return principal;
				}
				const live = await tokens.verifyAccess(suppliedToken);
				if (!live || !sameSessionOwner(ownerFromPrincipal(live), owner)) {
					return null;
				}
				return live;
			},
			buildChallenge: (error, scopes) => mcpChallenge(config, error, scopes),
			onDeniedChallenge: (challenge) => {
				deniedChallenge = challenge;
			},
			suppliedToken,
		};

		const authInfo: AuthInfo = {
			token: suppliedToken,
			clientId: principal.mode === "oauth" ? principal.grantId : principal.mode,
			scopes: [...principal.scopes],
			extra: authExtra as unknown as Record<string, unknown>,
		};

		const sessionId = request.headers.get("mcp-session-id");
		if (sessionId) {
			const entry = sessions.get(sessionId);
			if (!entry || !sameSessionOwner(entry.owner, owner)) {
				return privateMcpResponse(sessionNotFoundResponse());
			}
			entry.lastSeenAt = nowMs;
			const response = await entry.transport.handleRequest(request, {
				authInfo,
			});
			if (request.method === "DELETE") {
				await removeSessionById(sessionId);
			}
			return postProcessMcpResponse(response, suppliedToken, deniedChallenge);
		}

		if (request.method !== "POST") {
			return privateMcpResponse(
				Response.json(
					{
						jsonrpc: "2.0",
						error: {
							code: -32000,
							message: "Bad Request: Mcp-Session-Id header is required",
						},
						id: null,
					},
					{ status: 400 },
				),
			);
		}

		const server = createMcpServer({
			env,
			client: options.client,
			oauthEnabled: Boolean(config.oauth),
			defaultPrincipal: principal,
		});
		let initializedSessionId: string | undefined;
		const transport = new WebStandardStreamableHTTPServerTransport({
			sessionIdGenerator: () => crypto.randomUUID(),
			enableJsonResponse: true,
			maxRequestBodySize: MAX_MCP_REQUEST_BODY_BYTES,
			onsessioninitialized: async (newSessionId) => {
				initializedSessionId = newSessionId;
				await registerSession(newSessionId, owner, transport, server);
			},
			onsessionclosed: async (closedId) => {
				await removeSessionById(closedId);
			},
		});

		try {
			await server.connect(transport);
			const response = await transport.handleRequest(request, { authInfo });
			if (!initializedSessionId) {
				await transport.close().catch(() => undefined);
				await server.close().catch(() => undefined);
			}
			return await postProcessMcpResponse(
				response,
				suppliedToken,
				deniedChallenge,
			);
		} catch (error) {
			if (!initializedSessionId) {
				await transport.close().catch(() => undefined);
				await server.close().catch(() => undefined);
			}
			logger.error("MCP HTTP request failed", {
				error: error instanceof Error ? error.message : "Unknown error",
			});
			return privateMcpResponse(
				Response.json({ error: "MCP service unavailable" }, { status: 503 }),
			);
		}
	}

	async function readBrowserSession(request: Request) {
		if (!config.oauth) {
			return null;
		}
		const cookieValue = getCookie(
			request,
			sessionCookieName(config.oauth.production),
		);
		if (!cookieValue) {
			return null;
		}
		return verifySession(
			cookieValue,
			config.oauth.sessionSecret,
			clock().getTime(),
		);
	}

	const app = new Elysia()
		.get("/health", () =>
			Response.json({
				status: "ok",
				timestamp: clock().toISOString(),
				auth: {
					oauth: Boolean(config.oauth),
					bearer: Boolean(config.bearerToken),
				},
			}),
		)
		.get("/.well-known/oauth-protected-resource", () => {
			if (!config.oauth) {
				return oauthDisabledResponse();
			}
			return oauthResponse(
				Response.json(protectedResourceMetadata(config.oauth)),
			);
		})
		.get("/.well-known/oauth-protected-resource/mcp", () => {
			if (!config.oauth) {
				return oauthDisabledResponse();
			}
			return oauthResponse(
				Response.json(protectedResourceMetadata(config.oauth)),
			);
		})
		.get("/.well-known/oauth-authorization-server", () => {
			if (!config.oauth) {
				return oauthDisabledResponse();
			}
			return oauthResponse(
				Response.json(authorizationServerMetadata(config.oauth)),
			);
		})
		.post(
			"/auth/mcp/register",
			({ request }) => {
				if (!config.oauth || !store) {
					return oauthDisabledResponse();
				}
				const oauthConfig = config.oauth;
				return oauthRoute((req) =>
					registrationHandler(req, oauthConfig, store, clock()),
				)(request);
			},
			{ parse: "none" },
		)
		.post(
			"/auth/mcp/token",
			({ request }) => {
				if (!tokens) {
					return oauthDisabledResponse();
				}
				return oauthRoute((req) => tokenHandler(req, tokens))(request);
			},
			{ parse: "none" },
		)
		.post(
			"/auth/mcp/revoke",
			({ request }) => {
				if (!tokens) {
					return oauthDisabledResponse();
				}
				return oauthRoute((req) => revocationHandler(req, tokens))(request);
			},
			{ parse: "none" },
		)
		.all(
			"/auth/mcp/login",
			({ request }) => {
				if (!tokens) {
					return oauthDisabledResponse();
				}
				return oauthRoute((req) =>
					authorizationHandler(req, tokens, () => readBrowserSession(req), {
						clock,
						checkSubject,
					}),
				)(request);
			},
			{ parse: "none" },
		)
		.all(
			"/auth/mcp/connections",
			({ request }) => {
				if (!tokens) {
					return oauthDisabledResponse();
				}
				return oauthRoute((req) =>
					connectionsHandler(req, tokens, () => readBrowserSession(req), clock),
				)(request);
			},
			{ parse: "none" },
		)
		.get("/auth/discord/login", ({ request }) => {
			if (!config.oauth) {
				return oauthDisabledResponse();
			}
			return discordLoginHandler(request, config.oauth);
		})
		.get("/auth/discord/callback", ({ request }) => {
			if (!config.oauth) {
				return oauthDisabledResponse();
			}
			return discordCallbackHandler(request, config.oauth, {
				fetchFn: options.fetchFn,
				checkSubject,
				clock,
			});
		})
		.all(
			"/auth/discord/logout",
			({ request }) => {
				if (!config.oauth) {
					return oauthDisabledResponse();
				}
				return discordLogoutHandler(request, config.oauth);
			},
			{ parse: "none" },
		)
		.all("/mcp", ({ request }) => handleMcpRequest(request), { parse: "none" });

	return {
		app,
		config,
		store,
		init: async () => {
			if (ownedStore) {
				await ownedStore.init();
			}
		},
		close: async () => {
			for (const entry of [...sessions.values()]) {
				await closeSessionEntry(entry);
			}
			ownedStore?.close();
		},
	};
}
