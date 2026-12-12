import { afterEach, describe, expect, test } from "bun:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { ToolListChangedNotificationSchema } from "@modelcontextprotocol/sdk/types.js";
import {
	createHttpApp,
	type CreateHttpAppOptions,
	type HttpAppRuntime,
} from "../src/http/app.ts";
import { loadHttpAuthConfig } from "../src/oauth/config.ts";
import { pkceChallenge } from "../src/oauth/credentials.ts";
import type { DokployHttpClient } from "../src/types.ts";

const USER_A = "123456789012345678";
const USER_B = "234567890123456789";
const BLOCKED_USER = "987654321098765432";
const SESSION_SECRET = "test-session-secret-0123456789abcdef";

function createMockDokployClient(): {
	client: DokployHttpClient;
	calls: Array<{ method: "GET" | "POST"; path: string; payload?: unknown }>;
} {
	const calls: Array<{
		method: "GET" | "POST";
		path: string;
		payload?: unknown;
	}> = [];
	const client: DokployHttpClient = {
		async get<T = unknown>(path: string, options?: { params?: unknown }) {
			calls.push({ method: "GET", path, payload: options?.params });
			return {
				status: 200,
				data: [{ projectId: "proj-1", name: "demo" }] as T,
			};
		},
		async post<T = unknown>(path: string, body?: unknown) {
			calls.push({ method: "POST", path, payload: body });
			return {
				status: 200,
				data: { ok: true, path } as T,
			};
		},
	};
	return { client, calls };
}

function createMockDiscordFetch(
	usersByCode: Record<
		string,
		{ id: string; username: string; global_name?: string; avatar?: string }
	>,
): typeof fetch {
	const tokenToUser = new Map<
		string,
		{ id: string; username: string; global_name?: string; avatar?: string }
	>();
	return (async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = typeof input === "string" ? input : input.toString();
		if (url === "https://discord.com/api/oauth2/token") {
			const body =
				init?.body instanceof URLSearchParams
					? init.body
					: new URLSearchParams(String(init?.body ?? ""));
			const code = body.get("code") ?? "";
			const user = usersByCode[code];
			if (!user) {
				return Response.json({ error: "invalid_grant" }, { status: 400 });
			}
			const accessToken = `discord_access_${code}`;
			tokenToUser.set(accessToken, user);
			return Response.json({
				access_token: accessToken,
				token_type: "Bearer",
				expires_in: 3600,
			});
		}
		if (url === "https://discord.com/api/v10/users/@me") {
			const headers = new Headers(init?.headers);
			const auth = headers.get("authorization") ?? "";
			const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
			const user = tokenToUser.get(token);
			if (!user) {
				return Response.json({ message: "401: Unauthorized" }, { status: 401 });
			}
			return Response.json(user);
		}
		throw new Error(`Unexpected fetch URL in mock Discord handler: ${url}`);
	}) as typeof fetch;
}

class CookieJar {
	private readonly store = new Map<string, string>();

	ingest(response: Response): void {
		for (const header of response.headers.getSetCookie()) {
			const parts = header.split(";").map((part) => part.trim());
			const [nameValue, ...attrs] = parts;
			if (!nameValue) continue;
			const eq = nameValue.indexOf("=");
			if (eq <= 0) continue;
			const name = nameValue.slice(0, eq);
			const value = nameValue.slice(eq + 1);
			const isCleared = attrs.some(
				(attr) => attr.toLowerCase() === "max-age=0",
			);
			if (isCleared || value === "") {
				this.store.delete(name);
			} else {
				this.store.set(name, value);
			}
		}
	}

	header(): string {
		return [...this.store.entries()]
			.map(([name, value]) => `${name}=${value}`)
			.join("; ");
	}

	get(name: string): string | undefined {
		return this.store.get(name);
	}
}

function extractHiddenInput(html: string, name: string): string {
	const match = new RegExp(
		`<input[^>]*name="${name}"[^>]*value="([^"]*)"`,
		"i",
	).exec(html);
	if (!match?.[1]) {
		throw new Error(`Could not find hidden input "${name}" in HTML`);
	}
	return match[1]
		.replaceAll("&amp;", "&")
		.replaceAll("&lt;", "<")
		.replaceAll("&gt;", ">")
		.replaceAll("&quot;", '"')
		.replaceAll("&#39;", "'");
}

function extractHandoffUrl(html: string): URL {
	const match = /<a id="mcp-handoff"[^>]*href="([^"]+)"/i.exec(html);
	if (!match?.[1]) {
		throw new Error("Could not find mcp-handoff anchor in HTML");
	}
	const decoded = match[1]
		.replaceAll("&amp;", "&")
		.replaceAll("&lt;", "<")
		.replaceAll("&gt;", ">")
		.replaceAll("&quot;", '"')
		.replaceAll("&#39;", "'");
	return new URL(decoded);
}

interface OAuthFlowResult {
	accessToken: string;
	refreshToken?: string;
	scope: string;
	code: string;
	verifier: string;
	clientId: string;
	clientSecret?: string;
	redirectUri: string;
	jar: CookieJar;
}

async function runCompleteOAuthFlow(options: {
	runtime: HttpAppRuntime;
	issuer: string;
	discordCode: string;
	scope: string;
	authMethod?: "none" | "client_secret_post" | "client_secret_basic";
	grantTypes?: string[];
	clientId?: string;
	clientSecret?: string;
	redirectUri?: string;
	jar?: CookieJar;
}): Promise<OAuthFlowResult> {
	const { runtime, issuer, discordCode, scope } = options;
	const redirectUri =
		options.redirectUri ?? "http://127.0.0.1:43210/oauth/callback";
	const authMethod = options.authMethod ?? "client_secret_basic";
	const grantTypes = options.grantTypes ?? [
		"authorization_code",
		"refresh_token",
	];
	let clientId = options.clientId;
	let clientSecret = options.clientSecret;

	if (!clientId) {
		const regRes = await runtime.app.handle(
			new Request(`${issuer}/auth/mcp/register`, {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({
					client_name: "Test MCP Client",
					redirect_uris: [redirectUri],
					token_endpoint_auth_method: authMethod,
					grant_types: grantTypes,
					response_types: ["code"],
				}),
			}),
		);
		expect(regRes.status).toBe(201);
		const regBody = (await regRes.json()) as {
			client_id: string;
			client_secret?: string;
		};
		clientId = regBody.client_id;
		clientSecret = regBody.client_secret;
	}

	const verifier =
		"test-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyzABCDEF";
	const challenge = pkceChallenge(verifier);
	const state = "client-opaque-state-123";
	const jar = options.jar ?? new CookieJar();

	const startUrl = new URL(`${issuer}/auth/mcp/login`);
	startUrl.searchParams.set("client_id", clientId);
	startUrl.searchParams.set("redirect_uri", redirectUri);
	startUrl.searchParams.set("response_type", "code");
	startUrl.searchParams.set("code_challenge", challenge);
	startUrl.searchParams.set("code_challenge_method", "S256");
	startUrl.searchParams.set("resource", `${issuer}/mcp`);
	startUrl.searchParams.set("scope", scope);
	startUrl.searchParams.set("state", state);

	const step1 = await runtime.app.handle(
		new Request(startUrl.toString(), {
			headers: jar.header() ? { Cookie: jar.header() } : {},
		}),
	);
	expect(step1.status).toBe(303);
	jar.ingest(step1);
	const txLocation = new URL(step1.headers.get("location")!, issuer);
	const transaction = txLocation.searchParams.get("transaction")!;
	expect(transaction).toStartWith("dokploy2_tx_");

	// Resume transaction: if no session cookie yet, walk through Discord OAuth login/callback
	let consentRes = await runtime.app.handle(
		new Request(txLocation.toString(), {
			headers: { Cookie: jar.header() },
		}),
	);

	if (consentRes.status === 303) {
		const discordLoginLocation = new URL(
			consentRes.headers.get("location")!,
			issuer,
		);
		expect(discordLoginLocation.pathname).toBe("/auth/discord/login");

		const loginRes = await runtime.app.handle(
			new Request(discordLoginLocation.toString(), {
				headers: { Cookie: jar.header() },
			}),
		);
		expect(loginRes.status).toBe(303);
		jar.ingest(loginRes);
		const discordAuthUrl = new URL(loginRes.headers.get("location")!);
		expect(discordAuthUrl.origin).toBe("https://discord.com");
		expect(discordAuthUrl.searchParams.get("scope")).toBe("identify");
		const discordState = discordAuthUrl.searchParams.get("state")!;

		const callbackUrl = new URL(`${issuer}/auth/discord/callback`);
		callbackUrl.searchParams.set("code", discordCode);
		callbackUrl.searchParams.set("state", discordState);
		const callbackRes = await runtime.app.handle(
			new Request(callbackUrl.toString(), {
				headers: { Cookie: jar.header() },
			}),
		);
		expect(callbackRes.status).toBe(303);
		jar.ingest(callbackRes);
		const returnedLocation = new URL(
			callbackRes.headers.get("location")!,
			issuer,
		);
		expect(returnedLocation.pathname).toBe("/auth/mcp/login");

		consentRes = await runtime.app.handle(
			new Request(returnedLocation.toString(), {
				headers: { Cookie: jar.header() },
			}),
		);
	}

	expect(consentRes.status).toBe(200);
	const consentHtml = await consentRes.text();
	expect(consentHtml).not.toContain("\u2014");
	expect(consentRes.headers.get("x-frame-options")).toBe("DENY");
	expect(consentRes.headers.get("x-content-type-options")).toBe("nosniff");
	expect(consentRes.headers.get("referrer-policy")).toBe("strict-origin");
	expect(consentRes.headers.get("cache-control")).toBe("private, no-store");
	expect(consentRes.headers.get("content-security-policy")).toContain(
		"script-src 'sha256-",
	);

	const csrf = extractHiddenInput(consentHtml, "csrf");
	const approveRes = await runtime.app.handle(
		new Request(`${issuer}/auth/mcp/login`, {
			method: "POST",
			headers: {
				"Content-Type": "application/x-www-form-urlencoded",
				Origin: issuer,
				Cookie: jar.header(),
			},
			body: new URLSearchParams({
				transaction,
				csrf,
				decision: "allow",
			}),
		}),
	);
	expect(approveRes.status).toBe(200);
	jar.ingest(approveRes);
	const handoffHtml = await approveRes.text();
	expect(handoffHtml).not.toContain("\u2014");
	const callbackRedirect = extractHandoffUrl(handoffHtml);
	expect(callbackRedirect.origin + callbackRedirect.pathname).toBe(redirectUri);
	expect(callbackRedirect.searchParams.get("state")).toBe(state);
	expect(callbackRedirect.searchParams.get("iss")).toBe(issuer);
	const code = callbackRedirect.searchParams.get("code")!;
	expect(code).toStartWith("dokploy2_code_");

	const tokenHeaders: Record<string, string> = {
		"Content-Type": "application/x-www-form-urlencoded",
	};
	const tokenBody = new URLSearchParams({
		grant_type: "authorization_code",
		code,
		redirect_uri: redirectUri,
		code_verifier: verifier,
		resource: `${issuer}/mcp`,
	});
	if (authMethod === "client_secret_basic" && clientSecret) {
		const encoded = new TextEncoder()
			.encode(
				`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`,
			)
			.toBase64();
		tokenHeaders.Authorization = `Basic ${encoded}`;
	} else {
		tokenBody.set("client_id", clientId);
		if (authMethod === "client_secret_post" && clientSecret) {
			tokenBody.set("client_secret", clientSecret);
		}
	}

	const tokenRes = await runtime.app.handle(
		new Request(`${issuer}/auth/mcp/token`, {
			method: "POST",
			headers: tokenHeaders,
			body: tokenBody,
		}),
	);
	expect(tokenRes.status).toBe(200);
	const tokenJson = (await tokenRes.json()) as {
		access_token: string;
		refresh_token?: string;
		scope: string;
		resource: string;
	};
	expect(tokenJson.access_token).toStartWith("dokploy2_access_");
	expect(tokenJson.resource).toBe(`${issuer}/mcp`);

	return {
		accessToken: tokenJson.access_token,
		refreshToken: tokenJson.refresh_token,
		scope: tokenJson.scope,
		code,
		verifier,
		clientId,
		clientSecret,
		redirectUri,
		jar,
	};
}

function mcpJsonRequest(
	url: string,
	body: unknown,
	headers: Record<string, string>,
): Request {
	return new Request(url, {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			Accept: "application/json, text/event-stream",
			...headers,
		},
		body: JSON.stringify(body),
	});
}

describe("HTTP Streamable MCP and Discord OAuth 2.1", () => {
	const cleanups: Array<() => Promise<void> | void> = [];

	afterEach(async () => {
		while (cleanups.length > 0) {
			const fn = cleanups.pop()!;
			await fn();
		}
	});

	function createTrackedApp(options: CreateHttpAppOptions): HttpAppRuntime {
		const runtime = createHttpApp(options);
		cleanups.push(() => runtime.close());
		return runtime;
	}

	test("health endpoint reports auth flags and unconfigured /mcp fails closed", async () => {
		const runtime = createTrackedApp({
			env: { LOG_LEVEL: "silent" },
		});

		const health = await runtime.app.handle(
			new Request("http://127.0.0.1:3000/health"),
		);
		expect(health.status).toBe(200);
		const healthJson = (await health.json()) as {
			status: string;
			timestamp: string;
			auth: { oauth: boolean; bearer: boolean };
		};
		expect(healthJson.status).toBe("ok");
		expect(typeof healthJson.timestamp).toBe("string");
		expect(healthJson.auth).toEqual({ oauth: false, bearer: false });

		for (const method of ["POST", "GET", "DELETE"]) {
			const res = await runtime.app.handle(
				new Request("http://127.0.0.1:3000/mcp", { method }),
			);
			expect(res.status).toBe(404);
			expect(await res.json()).toEqual({ error: "MCP is disabled" });
		}

		// Metadata endpoints also return 404 when OAuth is disabled
		const meta = await runtime.app.handle(
			new Request(
				"http://127.0.0.1:3000/.well-known/oauth-authorization-server",
			),
		);
		expect(meta.status).toBe(404);
	});

	test("Origin enforcement, method 405, and bearer secret scrubbing on /mcp", async () => {
		const token = "super-secret-static-bearer-token-value";
		const issuer = "http://127.0.0.1:3000";
		const { client } = createMockDokployClient();
		const runtime = createTrackedApp({
			env: {
				LOG_LEVEL: "silent",
				MCP_PUBLIC_URL: issuer,
				MCP_BEARER_TOKEN: token,
				DOKPLOY_TOOL_PRESET: "minimal",
			},
			client,
		});

		// Missing Authorization -> 401
		const unauth = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{ jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
				{},
			),
		);
		expect(unauth.status).toBe(401);
		expect(unauth.headers.get("www-authenticate")).toContain(
			'Bearer realm="dokploy-mcp"',
		);

		// Mismatched Origin -> 403
		const badOrigin = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{ jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
				{
					Authorization: `Bearer ${token}`,
					Origin: "https://evil.example",
				},
			),
		);
		expect(badOrigin.status).toBe(403);
		expect(await badOrigin.json()).toEqual({ error: "Invalid origin" });

		// Unsupported method -> 405 with Allow header
		const putRes = await runtime.app.handle(
			new Request(`${issuer}/mcp`, {
				method: "PUT",
				headers: { Authorization: `Bearer ${token}` },
			}),
		);
		expect(putRes.status).toBe(405);
		expect(putRes.headers.get("allow")).toBe("GET, POST, DELETE");

		// Echoed bearer token in JSON-RPC id is scrubbed from response text
		const initRes = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{
					jsonrpc: "2.0",
					id: token,
					method: "initialize",
					params: {
						protocolVersion: "2025-03-26",
						capabilities: {},
						clientInfo: { name: "test", version: "1.0.0" },
					},
				},
				{
					Authorization: `Bearer ${token}`,
					Origin: issuer,
				},
			),
		);
		expect(initRes.status).toBe(200);
		const bodyText = await initRes.text();
		expect(bodyText).not.toContain(token);
		expect(bodyText).toContain("[REDACTED]");
	});

	test("static MCP_BEARER_TOKEN works end-to-end with MCP SDK Client and StreamableHTTPClientTransport", async () => {
		const token = "bearer-e2e-token-123456";
		const { client: dokployClient, calls } = createMockDokployClient();

		let runtime!: HttpAppRuntime;
		const server = Bun.serve({
			hostname: "127.0.0.1",
			port: 0,
			fetch: (req) => runtime.app.handle(req),
		});
		cleanups.push(() => server.stop(true));

		const origin = `http://127.0.0.1:${server.port}`;
		runtime = createTrackedApp({
			env: {
				LOG_LEVEL: "silent",
				MCP_PUBLIC_URL: origin,
				MCP_BEARER_TOKEN: token,
				DOKPLOY_TOOL_PRESET: "minimal",
			},
			client: dokployClient,
		});

		const transport = new StreamableHTTPClientTransport(
			new URL(`${origin}/mcp`),
			{
				requestInit: {
					headers: {
						Authorization: `Bearer ${token}`,
					},
				},
			},
		);
		const mcpClient = new Client({
			name: "dokploy-test-client",
			version: "1.0.0",
		});

		let listChangedCount = 0;
		let resolveListChanged!: () => void;
		const listChangedPromise = new Promise<void>((resolve) => {
			resolveListChanged = resolve;
		});
		mcpClient.setNotificationHandler(ToolListChangedNotificationSchema, () => {
			listChangedCount += 1;
			resolveListChanged();
		});

		await mcpClient.connect(transport);
		cleanups.push(() => mcpClient.close().catch(() => undefined));

		const sessionId = transport.sessionId;
		expect(typeof sessionId).toBe("string");
		expect(sessionId!.length).toBeGreaterThan(10);

		const initialTools = await mcpClient.listTools();
		const initialNames = initialTools.tools.map((tool) => tool.name);
		expect(initialNames).toContain("project-all");
		expect(initialNames).toContain("dokploy-loadTools");
		expect(initialNames).not.toContain("postgres-one");

		// Call a read tool via mocked DokployHttpClient
		const projectResult = await mcpClient.callTool({
			name: "project-all",
			arguments: {},
		});
		expect(projectResult.isError).not.toBe(true);
		expect(calls.some((call) => call.path === "/project.all")).toBe(true);

		// Load postgres group dynamically and verify notifications/tools/list_changed
		const loadResult = await mcpClient.callTool({
			name: "dokploy-loadTools",
			arguments: { tags: ["postgres"] },
		});
		expect(loadResult.isError).not.toBe(true);

		await Promise.race([
			listChangedPromise,
			Bun.sleep(3_000).then(() => {
				throw new Error(
					"Timed out waiting for notifications/tools/list_changed",
				);
			}),
		]);
		expect(listChangedCount).toBe(1);

		const updatedTools = await mcpClient.listTools();
		expect(
			updatedTools.tools.some((tool) => tool.name === "postgres-one"),
		).toBe(true);

		// Terminate session via DELETE /mcp and confirm 404 afterwards
		await transport.terminateSession();
		const afterDelete = await runtime.app.handle(
			mcpJsonRequest(
				`${origin}/mcp`,
				{ jsonrpc: "2.0", id: 99, method: "tools/list", params: {} },
				{
					Authorization: `Bearer ${token}`,
					"mcp-session-id": sessionId!,
				},
			),
		);
		expect(afterDelete.status).toBe(404);
		const afterDeleteBody = (await afterDelete.json()) as {
			error: { code: number; message: string };
		};
		expect(afterDeleteBody.error.code).toBe(-32001);
	});

	test("read-only mode caps OAuth approved scopes to dokploy.read", () => {
		const cfg = loadHttpAuthConfig({
			MCP_PUBLIC_URL: "http://127.0.0.1:3000",
			SESSION_SECRET,
			DISCORD_CLIENT_ID: "discord-client-id",
			DISCORD_CLIENT_SECRET: "discord-client-secret",
			DISCORD_ALLOWED_USER_IDS: USER_A,
			OAUTH_APPROVED_SCOPES: "dokploy.read dokploy.write dokploy.destructive",
			DOKPLOY_READ_ONLY: "true",
		});
		expect(cfg.oauth?.approvedScopes).toEqual(["dokploy.read"]);
		expect(cfg.bearerScopes).toEqual(["dokploy.read"]);
	});

	test("full OAuth 2.1 flow, RFC metadata, DCR, Discord login, CSRF consent, scope 403, and code replay revocation", async () => {
		const issuer = "http://127.0.0.1:3000";
		const { client: dokployClient } = createMockDokployClient();
		const env: Record<string, string | undefined> = {
			LOG_LEVEL: "silent",
			MCP_PUBLIC_URL: issuer,
			SESSION_SECRET,
			DISCORD_CLIENT_ID: "discord-app-1",
			DISCORD_CLIENT_SECRET: "discord-secret-1",
			DISCORD_ALLOWED_USER_IDS: `${USER_A},${USER_B}`,
			OAUTH_DB_PATH: ":memory:",
			DOKPLOY_TOOL_PRESET: "minimal",
		};
		const runtime = createTrackedApp({
			env,
			client: dokployClient,
			fetchFn: createMockDiscordFetch({
				"code-user-a": {
					id: USER_A,
					username: "alice",
					global_name: "Alice Admin",
				},
				"code-blocked": {
					id: BLOCKED_USER,
					username: "intruder",
				},
			}),
		});

		// RFC 9728 protected resource metadata (both paths)
		for (const path of [
			"/.well-known/oauth-protected-resource",
			"/.well-known/oauth-protected-resource/mcp",
		]) {
			const res = await runtime.app.handle(new Request(`${issuer}${path}`));
			expect(res.status).toBe(200);
			const meta = (await res.json()) as {
				resource: string;
				authorization_servers: string[];
				scopes_supported: string[];
			};
			expect(meta.resource).toBe(`${issuer}/mcp`);
			expect(meta.authorization_servers).toEqual([issuer]);
			expect(meta.scopes_supported).toEqual([
				"dokploy.read",
				"dokploy.write",
				"dokploy.destructive",
			]);
		}

		// RFC 8414 authorization server metadata
		const asRes = await runtime.app.handle(
			new Request(`${issuer}/.well-known/oauth-authorization-server`),
		);
		expect(asRes.status).toBe(200);
		const asMeta = (await asRes.json()) as {
			issuer: string;
			authorization_endpoint: string;
			token_endpoint: string;
			revocation_endpoint: string;
			registration_endpoint: string;
			code_challenge_methods_supported: string[];
			authorization_response_iss_parameter_supported: boolean;
		};
		expect(asMeta.issuer).toBe(issuer);
		expect(asMeta.authorization_endpoint).toBe(`${issuer}/auth/mcp/login`);
		expect(asMeta.token_endpoint).toBe(`${issuer}/auth/mcp/token`);
		expect(asMeta.revocation_endpoint).toBe(`${issuer}/auth/mcp/revoke`);
		expect(asMeta.registration_endpoint).toBe(`${issuer}/auth/mcp/register`);
		expect(asMeta.code_challenge_methods_supported).toEqual(["S256"]);
		expect(asMeta.authorization_response_iss_parameter_supported).toBe(true);

		// Reject non-loopback HTTP redirect URI in DCR
		const badReg = await runtime.app.handle(
			new Request(`${issuer}/auth/mcp/register`, {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({
					client_name: "Bad Client",
					redirect_uris: ["http://evil.example/cb"],
				}),
			}),
		);
		expect(badReg.status).toBe(400);
		expect((await badReg.json()).error).toBe("invalid_redirect_uri");

		// Reject non-allowlisted Discord user on callback
		const blockedJar = new CookieJar();
		const blockedLogin = await runtime.app.handle(
			new Request(`${issuer}/auth/discord/login?state=/auth/mcp/connections`),
		);
		expect(blockedLogin.status).toBe(303);
		blockedJar.ingest(blockedLogin);
		const blockedState = new URL(
			blockedLogin.headers.get("location")!,
		).searchParams.get("state")!;
		const blockedCb = await runtime.app.handle(
			new Request(
				`${issuer}/auth/discord/callback?code=code-blocked&state=${encodeURIComponent(blockedState)}`,
				{ headers: { Cookie: blockedJar.header() } },
			),
		);
		expect(blockedCb.status).toBe(403);
		blockedJar.ingest(blockedCb);
		expect(blockedJar.get("dokploy_mcp_session")).toBeUndefined();

		// Reject tampered Discord state cookie
		const badStateCb = await runtime.app.handle(
			new Request(
				`${issuer}/auth/discord/callback?code=code-user-a&state=tampered-state`,
				{ headers: { Cookie: blockedJar.header() } },
			),
		);
		expect(badStateCb.status).toBe(400);

		// Full OAuth 2.1 flow with read-only scope
		const flow = await runCompleteOAuthFlow({
			runtime,
			issuer,
			discordCode: "code-user-a",
			scope: "dokploy.read",
			authMethod: "client_secret_basic",
		});

		// Initialize MCP session with OAuth access token
		const initRes = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{
					jsonrpc: "2.0",
					id: 1,
					method: "initialize",
					params: {
						protocolVersion: "2025-03-26",
						capabilities: {},
						clientInfo: { name: "oauth-client", version: "1.0.0" },
					},
				},
				{ Authorization: `Bearer ${flow.accessToken}` },
			),
		);
		expect(initRes.status).toBe(200);
		const sessionId = initRes.headers.get("mcp-session-id")!;
		expect(sessionId).toBeTruthy();

		// Read-only tool succeeds with dokploy.read
		const readCall = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{
					jsonrpc: "2.0",
					id: 2,
					method: "tools/call",
					params: { name: "project-all", arguments: {} },
				},
				{
					Authorization: `Bearer ${flow.accessToken}`,
					"mcp-session-id": sessionId,
				},
			),
		);
		expect(readCall.status).toBe(200);
		const readBody = (await readCall.json()) as {
			result: { isError?: boolean; structuredContent: { success: boolean } };
		};
		expect(readBody.result.isError).not.toBe(true);
		expect(readBody.result.structuredContent.success).toBe(true);

		// Write tool fails with HTTP 403 and insufficient_scope WWW-Authenticate
		const writeCall = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{
					jsonrpc: "2.0",
					id: 3,
					method: "tools/call",
					params: {
						name: "project-create",
						arguments: { name: "blocked-write" },
					},
				},
				{
					Authorization: `Bearer ${flow.accessToken}`,
					"mcp-session-id": sessionId,
				},
			),
		);
		expect(writeCall.status).toBe(403);
		const wwwAuth = writeCall.headers.get("www-authenticate") ?? "";
		expect(wwwAuth).toContain('error="insufficient_scope"');
		expect(wwwAuth).toContain("dokploy.write");

		// Replaying the consumed authorization code revokes the issued grant!
		const encodedAuth = new TextEncoder()
			.encode(
				`${encodeURIComponent(flow.clientId)}:${encodeURIComponent(flow.clientSecret!)}`,
			)
			.toBase64();
		const replayRes = await runtime.app.handle(
			new Request(`${issuer}/auth/mcp/token`, {
				method: "POST",
				headers: {
					"Content-Type": "application/x-www-form-urlencoded",
					Authorization: `Basic ${encodedAuth}`,
				},
				body: new URLSearchParams({
					grant_type: "authorization_code",
					code: flow.code,
					redirect_uri: flow.redirectUri,
					code_verifier: flow.verifier,
					resource: `${issuer}/mcp`,
				}),
			}),
		);
		expect(replayRes.status).toBe(400);
		expect((await replayRes.json()).error).toBe("invalid_grant");

		// Previously issued access token is now revoked (401)
		const afterReplay = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{
					jsonrpc: "2.0",
					id: 4,
					method: "tools/call",
					params: { name: "project-all", arguments: {} },
				},
				{
					Authorization: `Bearer ${flow.accessToken}`,
					"mcp-session-id": sessionId,
				},
			),
		);
		expect(afterReplay.status).toBe(401);
	});

	test("refresh token rotation, refresh replay family revocation, session hijacking rejection, live allowlist removal, connections disconnect, and RFC 7009 revoke", async () => {
		const issuer = "http://127.0.0.1:3000";
		const { client: dokployClient } = createMockDokployClient();
		const env: Record<string, string | undefined> = {
			LOG_LEVEL: "silent",
			MCP_PUBLIC_URL: issuer,
			SESSION_SECRET,
			DISCORD_CLIENT_ID: "discord-app-2",
			DISCORD_CLIENT_SECRET: "discord-secret-2",
			DISCORD_ALLOWED_USER_IDS: `${USER_A},${USER_B}`,
			OAUTH_DB_PATH: ":memory:",
			DOKPLOY_TOOL_PRESET: "minimal",
		};
		const runtime = createTrackedApp({
			env,
			client: dokployClient,
			fetchFn: createMockDiscordFetch({
				"code-a-1": { id: USER_A, username: "alice" },
				"code-a-2": { id: USER_A, username: "alice" },
				"code-b-1": { id: USER_B, username: "bob" },
			}),
		});

		// 1. Refresh rotation and replay family revocation
		const flow1 = await runCompleteOAuthFlow({
			runtime,
			issuer,
			discordCode: "code-a-1",
			scope: "dokploy.read dokploy.write",
			authMethod: "client_secret_post",
		});
		expect(flow1.refreshToken).toStartWith("dokploy2_refresh_");

		const rotateRes = await runtime.app.handle(
			new Request(`${issuer}/auth/mcp/token`, {
				method: "POST",
				headers: { "Content-Type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({
					grant_type: "refresh_token",
					client_id: flow1.clientId,
					client_secret: flow1.clientSecret!,
					refresh_token: flow1.refreshToken!,
					scope: "dokploy.read",
				}),
			}),
		);
		expect(rotateRes.status).toBe(200);
		const rotated = (await rotateRes.json()) as {
			access_token: string;
			refresh_token: string;
			scope: string;
		};
		expect(rotated.scope).toBe("dokploy.read");
		expect(rotated.refresh_token).not.toBe(flow1.refreshToken);

		// Replay old refresh token -> 400 invalid_grant AND revokes entire grant family
		const replayRefresh = await runtime.app.handle(
			new Request(`${issuer}/auth/mcp/token`, {
				method: "POST",
				headers: { "Content-Type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({
					grant_type: "refresh_token",
					client_id: flow1.clientId,
					client_secret: flow1.clientSecret!,
					refresh_token: flow1.refreshToken!,
				}),
			}),
		);
		expect(replayRefresh.status).toBe(400);
		expect((await replayRefresh.json()).error).toBe("invalid_grant");

		// Rotated access token and refresh token are both revoked now
		const revokedAccessCheck = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{ jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
				{ Authorization: `Bearer ${rotated.access_token}` },
			),
		);
		expect(revokedAccessCheck.status).toBe(401);

		// 2. Session principal hijacking rejection (User A vs User B)
		const flowA = await runCompleteOAuthFlow({
			runtime,
			issuer,
			discordCode: "code-a-2",
			scope: "dokploy.read",
			authMethod: "none",
			jar: flow1.jar,
		});
		const flowB = await runCompleteOAuthFlow({
			runtime,
			issuer,
			discordCode: "code-b-1",
			scope: "dokploy.read",
			authMethod: "none",
		});

		const initA = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{
					jsonrpc: "2.0",
					id: 10,
					method: "initialize",
					params: {
						protocolVersion: "2025-03-26",
						capabilities: {},
						clientInfo: { name: "client-a", version: "1.0.0" },
					},
				},
				{ Authorization: `Bearer ${flowA.accessToken}` },
			),
		);
		expect(initA.status).toBe(200);
		const sessionA = initA.headers.get("mcp-session-id")!;

		// User B tries to hijack User A's mcp-session-id -> 404 JSON-RPC error
		const hijackRes = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{
					jsonrpc: "2.0",
					id: 11,
					method: "tools/list",
					params: {},
				},
				{
					Authorization: `Bearer ${flowB.accessToken}`,
					"mcp-session-id": sessionA,
				},
			),
		);
		expect(hijackRes.status).toBe(404);
		const hijackBody = (await hijackRes.json()) as {
			error: { code: number; message: string };
		};
		expect(hijackBody.error.code).toBe(-32001);

		// Same user (User A) with a DIFFERENT OAuth grant also cannot use sessionA
		const flowAOtherGrant = await runCompleteOAuthFlow({
			runtime,
			issuer,
			discordCode: "code-a-2",
			scope: "dokploy.read",
			authMethod: "none",
			jar: flowA.jar,
		});
		const crossGrantHijack = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{
					jsonrpc: "2.0",
					id: 110,
					method: "tools/list",
					params: {},
				},
				{
					Authorization: `Bearer ${flowAOtherGrant.accessToken}`,
					"mcp-session-id": sessionA,
				},
			),
		);
		expect(crossGrantHijack.status).toBe(404);

		// 3. RFC 7009 /auth/mcp/revoke invalidates User B's grant
		const revokeB = await runtime.app.handle(
			new Request(`${issuer}/auth/mcp/revoke`, {
				method: "POST",
				headers: { "Content-Type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({
					client_id: flowB.clientId,
					token: flowB.accessToken,
				}),
			}),
		);
		expect(revokeB.status).toBe(200);

		const bAfterRevoke = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{ jsonrpc: "2.0", id: 12, method: "initialize", params: {} },
				{ Authorization: `Bearer ${flowB.accessToken}` },
			),
		);
		expect(bAfterRevoke.status).toBe(401);

		// 4. /auth/mcp/connections revokes all grants for signed-in User A
		const connGet = await runtime.app.handle(
			new Request(`${issuer}/auth/mcp/connections`, {
				headers: { Cookie: flowA.jar.header() },
			}),
		);
		expect(connGet.status).toBe(200);
		const connHtml = await connGet.text();
		expect(connHtml).not.toContain("\u2014");
		const connCsrf = extractHiddenInput(connHtml, "csrf");

		// Mismatched Origin on /auth/mcp/connections POST is rejected
		const connBadOrigin = await runtime.app.handle(
			new Request(`${issuer}/auth/mcp/connections`, {
				method: "POST",
				headers: {
					"Content-Type": "application/x-www-form-urlencoded",
					Origin: "https://evil.example",
					Cookie: flowA.jar.header(),
				},
				body: new URLSearchParams({ csrf: connCsrf, decision: "revoke" }),
			}),
		);
		expect(connBadOrigin.status).toBe(400);

		// Valid disconnect revokes User A's grant
		const connPost = await runtime.app.handle(
			new Request(`${issuer}/auth/mcp/connections`, {
				method: "POST",
				headers: {
					"Content-Type": "application/x-www-form-urlencoded",
					Origin: issuer,
					Cookie: flowA.jar.header(),
				},
				body: new URLSearchParams({ csrf: connCsrf, decision: "revoke" }),
			}),
		);
		expect(connPost.status).toBe(200);

		const aAfterDisconnect = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{ jsonrpc: "2.0", id: 13, method: "tools/list", params: {} },
				{
					Authorization: `Bearer ${flowA.accessToken}`,
					"mcp-session-id": sessionA,
				},
			),
		);
		expect(aAfterDisconnect.status).toBe(401);

		// 5. Live allowlist removal immediately revokes active grants
		const flowA2 = await runCompleteOAuthFlow({
			runtime,
			issuer,
			discordCode: "code-a-2",
			scope: "dokploy.read",
			authMethod: "none",
			jar: flowA.jar,
		});
		env.DISCORD_ALLOWED_USER_IDS = USER_B; // Remove USER_A live

		const afterAllowlistRemoval = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{ jsonrpc: "2.0", id: 14, method: "initialize", params: {} },
				{ Authorization: `Bearer ${flowA2.accessToken}` },
			),
		);
		expect(afterAllowlistRemoval.status).toBe(401);

		// Even if re-added later, the grant was permanently revoked in SQLite
		env.DISCORD_ALLOWED_USER_IDS = `${USER_A},${USER_B}`;
		const afterReAdd = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{ jsonrpc: "2.0", id: 15, method: "initialize", params: {} },
				{ Authorization: `Bearer ${flowA2.accessToken}` },
			),
		);
		expect(afterReAdd.status).toBe(401);
	});

	test("bounded MCP session table evicts oldest session when maxSessions is exceeded", async () => {
		const token = "eviction-bearer-token";
		const issuer = "http://127.0.0.1:3000";
		const { client } = createMockDokployClient();
		const runtime = createTrackedApp({
			env: {
				LOG_LEVEL: "silent",
				MCP_PUBLIC_URL: issuer,
				MCP_BEARER_TOKEN: token,
				DOKPLOY_TOOL_PRESET: "minimal",
			},
			client,
			maxSessions: 2,
		});

		const initSession = async (id: number) => {
			const res = await runtime.app.handle(
				mcpJsonRequest(
					`${issuer}/mcp`,
					{
						jsonrpc: "2.0",
						id,
						method: "initialize",
						params: {
							protocolVersion: "2025-03-26",
							capabilities: {},
							clientInfo: { name: `c-${id}`, version: "1.0.0" },
						},
					},
					{ Authorization: `Bearer ${token}` },
				),
			);
			expect(res.status).toBe(200);
			return res.headers.get("mcp-session-id")!;
		};

		const s1 = await initSession(1);
		const s2 = await initSession(2);
		const s3 = await initSession(3);
		expect(s1).not.toBe(s2);
		expect(s2).not.toBe(s3);

		// s1 was evicted -> 404, while s3 remains live -> 200
		const checkS1 = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{ jsonrpc: "2.0", id: 4, method: "tools/list", params: {} },
				{ Authorization: `Bearer ${token}`, "mcp-session-id": s1 },
			),
		);
		expect(checkS1.status).toBe(404);

		const checkS3 = await runtime.app.handle(
			mcpJsonRequest(
				`${issuer}/mcp`,
				{ jsonrpc: "2.0", id: 5, method: "tools/list", params: {} },
				{ Authorization: `Bearer ${token}`, "mcp-session-id": s3 },
			),
		);
		expect(checkS3.status).toBe(200);
	});

	test("CLI entrypoint rejects --sse and MCP_TRANSPORT=sse explicitly", () => {
		const flagRun = Bun.spawnSync(["bun", "src/index.ts", "--sse"], {
			stdout: "pipe",
			stderr: "pipe",
		});
		expect(flagRun.exitCode).toBe(1);
		expect(new TextDecoder().decode(flagRun.stderr)).toContain(
			"Streamable HTTP on /mcp",
		);

		const envRun = Bun.spawnSync(["bun", "src/index.ts"], {
			env: { ...Bun.env, MCP_TRANSPORT: "sse" },
			stdout: "pipe",
			stderr: "pipe",
		});
		expect(envRun.exitCode).toBe(1);
		expect(new TextDecoder().decode(envRun.stderr)).toContain(
			"Streamable HTTP on /mcp",
		);
	});

	test("consent page rejects bad Origin and bad CSRF, supports deny decision, and Discord callback enforces 64 KiB JSON limit", async () => {
		const issuer = "http://127.0.0.1:3000";
		const { client } = createMockDokployClient();
		const oversizedPayload = JSON.stringify({
			access_token: "a".repeat(70 * 1024),
		});
		const runtime = createTrackedApp({
			env: {
				LOG_LEVEL: "silent",
				MCP_PUBLIC_URL: issuer,
				SESSION_SECRET,
				DISCORD_CLIENT_ID: "discord-app-3",
				DISCORD_CLIENT_SECRET: "discord-secret-3",
				DISCORD_ALLOWED_USER_IDS: USER_A,
				OAUTH_DB_PATH: ":memory:",
				DOKPLOY_TOOL_PRESET: "minimal",
			},
			client,
			fetchFn: (async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = typeof input === "string" ? input : input.toString();
				if (url === "https://discord.com/api/oauth2/token") {
					const body =
						init?.body instanceof URLSearchParams
							? init.body
							: new URLSearchParams(String(init?.body ?? ""));
					if (body.get("code") === "oversized") {
						return new Response(oversizedPayload, {
							status: 200,
							headers: { "Content-Type": "application/json" },
						});
					}
					return Response.json({
						access_token: "discord_token_ok",
						token_type: "Bearer",
					});
				}
				return Response.json({ id: USER_A, username: "alice" });
			}) as typeof fetch,
		});

		// Oversized Discord token JSON (> 64 KiB) is rejected with 503
		const jarOversized = new CookieJar();
		const startDiscord = await runtime.app.handle(
			new Request(`${issuer}/auth/discord/login`),
		);
		jarOversized.ingest(startDiscord);
		const dState = new URL(
			startDiscord.headers.get("location")!,
		).searchParams.get("state")!;
		const oversizedCb = await runtime.app.handle(
			new Request(
				`${issuer}/auth/discord/callback?code=oversized&state=${encodeURIComponent(dState)}`,
				{ headers: { Cookie: jarOversized.header() } },
			),
		);
		expect(oversizedCb.status).toBe(503);

		// Valid Discord login establishes session
		const jar = new CookieJar();
		const loginRes = await runtime.app.handle(
			new Request(`${issuer}/auth/discord/login?state=/auth/mcp/connections`),
		);
		jar.ingest(loginRes);
		const okState = new URL(loginRes.headers.get("location")!).searchParams.get(
			"state",
		)!;
		const cbRes = await runtime.app.handle(
			new Request(
				`${issuer}/auth/discord/callback?code=valid&state=${encodeURIComponent(okState)}`,
				{ headers: { Cookie: jar.header() } },
			),
		);
		expect(cbRes.status).toBe(303);
		jar.ingest(cbRes);

		// Register client and start consent flow
		const redirectUri = "http://127.0.0.1:43211/cb";
		const reg = await runtime.app.handle(
			new Request(`${issuer}/auth/mcp/register`, {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({
					client_name: "Consent Guard Client",
					redirect_uris: [redirectUri],
					token_endpoint_auth_method: "none",
				}),
			}),
		);
		const { client_id: clientId } = (await reg.json()) as {
			client_id: string;
		};
		const startUrl = new URL(`${issuer}/auth/mcp/login`);
		startUrl.searchParams.set("client_id", clientId);
		startUrl.searchParams.set("redirect_uri", redirectUri);
		startUrl.searchParams.set("response_type", "code");
		startUrl.searchParams.set(
			"code_challenge",
			pkceChallenge("verifier-for-consent-guard-0123456789abcdefghijk"),
		);
		startUrl.searchParams.set("code_challenge_method", "S256");
		startUrl.searchParams.set("resource", `${issuer}/mcp`);
		startUrl.searchParams.set("state", "st-deny");

		const txRes = await runtime.app.handle(
			new Request(startUrl.toString(), { headers: { Cookie: jar.header() } }),
		);
		jar.ingest(txRes);
		const txUrl = new URL(txRes.headers.get("location")!, issuer);
		const transaction = txUrl.searchParams.get("transaction")!;

		const formRes = await runtime.app.handle(
			new Request(txUrl.toString(), { headers: { Cookie: jar.header() } }),
		);
		expect(formRes.status).toBe(200);
		const csrf = extractHiddenInput(await formRes.text(), "csrf");

		// Bad Origin -> 400
		const badOrigin = await runtime.app.handle(
			new Request(`${issuer}/auth/mcp/login`, {
				method: "POST",
				headers: {
					"Content-Type": "application/x-www-form-urlencoded",
					Origin: "https://evil.example",
					Cookie: jar.header(),
				},
				body: new URLSearchParams({ transaction, csrf, decision: "allow" }),
			}),
		);
		expect(badOrigin.status).toBe(400);

		// Bad CSRF -> 400
		const badCsrf = await runtime.app.handle(
			new Request(`${issuer}/auth/mcp/login`, {
				method: "POST",
				headers: {
					"Content-Type": "application/x-www-form-urlencoded",
					Origin: issuer,
					Cookie: jar.header(),
				},
				body: new URLSearchParams({
					transaction,
					csrf: "invalid-csrf-token",
					decision: "allow",
				}),
			}),
		);
		expect(badCsrf.status).toBe(400);

		// Deny decision -> handoff page with error=access_denied
		const denyRes = await runtime.app.handle(
			new Request(`${issuer}/auth/mcp/login`, {
				method: "POST",
				headers: {
					"Content-Type": "application/x-www-form-urlencoded",
					Origin: issuer,
					Cookie: jar.header(),
				},
				body: new URLSearchParams({ transaction, csrf, decision: "deny" }),
			}),
		);
		expect(denyRes.status).toBe(200);
		const denyUrl = extractHandoffUrl(await denyRes.text());
		expect(denyUrl.searchParams.get("error")).toBe("access_denied");
		expect(denyUrl.searchParams.get("state")).toBe("st-deny");
	});
});
