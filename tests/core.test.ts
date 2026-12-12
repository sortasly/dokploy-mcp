import { afterEach, describe, expect, it, mock } from "bun:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
	ErrorCode,
	McpError,
	ToolListChangedNotificationSchema,
	ToolSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import {
	createDokployClient,
	DokployApiError,
	getServerErrorMessage,
} from "../src/client/dokployClient.ts";
import {
	DEFAULT_REDACTED_FIELDS,
	redactSecretsInText,
	redactSensitive,
} from "../src/client/redact.ts";
import { formatToolError, formatToolSuccess } from "../src/client/response.ts";
import {
	isDynamicLoadingEnabled,
	isReadOnlyMode,
	loadDokployConfig,
	parseCustomHeaders,
} from "../src/config.ts";
import { generatedTools } from "../src/generated/tools.ts";
import { createLogger } from "../src/logger.ts";
import { createToolPager, paginateTools } from "../src/mcp/pagination.ts";
import { toDraft2020_12JsonSchema } from "../src/mcp/schema.ts";
import {
	isReadOnlyTool,
	isWorkflowTool,
	permitsTool,
	requiredToolScopes,
} from "../src/mcp/scopes.ts";
import {
	createMcpServer,
	type DeniedChallengeRecord,
	type McpAuthExtra,
} from "../src/mcp/server.ts";
import {
	type AnyTool,
	type DokployHttpClient,
	MCP_SCOPES,
	type McpPrincipal,
} from "../src/types.ts";
import {
	deployAndWait,
	latestDeployment,
	type WorkflowClock,
} from "../src/workflows/deployment.ts";
import { workflowTools } from "../src/workflows/index.ts";

const LOAD_TOOLS = "dokploy-loadTools";
const allTools: AnyTool[] = [...generatedTools, ...workflowTools];

function countByTags(tags: string[], options?: { readOnly?: boolean }): number {
	const wanted = new Set(tags.map((tag) => tag.toLowerCase()));
	return allTools.filter(
		(tool) =>
			wanted.has(tool.tag.toLowerCase()) &&
			(!options?.readOnly || isReadOnlyTool(tool)),
	).length;
}

function makeMockClient(): DokployHttpClient & {
	getCalls: Array<{ path: string; options?: unknown }>;
	postCalls: Array<{ path: string; body?: unknown; options?: unknown }>;
} {
	const getCalls: Array<{ path: string; options?: unknown }> = [];
	const postCalls: Array<{ path: string; body?: unknown; options?: unknown }> =
		[];
	return {
		getCalls,
		postCalls,
		async get<T = unknown>(path: string, options?: unknown) {
			getCalls.push({ path, options });
			return { status: 200, data: {} as T };
		},
		async post<T = unknown>(path: string, body?: unknown, options?: unknown) {
			postCalls.push({ path, body, options });
			return { status: 200, data: {} as T };
		},
	};
}

function parseToolResultPayload(
	result: Awaited<ReturnType<Client["callTool"]>>,
) {
	return JSON.parse(
		(result.content as Array<{ text: string }>)[0]?.text ?? "{}",
	);
}

describe("Logger", () => {
	const originalLog = console.log;
	const originalError = console.error;
	const originalLogLevel = Bun.env.LOG_LEVEL;

	afterEach(() => {
		console.log = originalLog;
		console.error = originalError;
		if (originalLogLevel === undefined) {
			delete Bun.env.LOG_LEVEL;
		} else {
			Bun.env.LOG_LEVEL = originalLogLevel;
		}
	});

	it("writes structured JSON only to stderr and never stdout", () => {
		const stdoutLines: unknown[] = [];
		const stderrLines: unknown[] = [];
		console.log = (...args: unknown[]) => stdoutLines.push(args);
		console.error = (...args: unknown[]) => stderrLines.push(args);

		const logger = createLogger("TestScope");
		logger.info("hello", { ok: true });
		logger.warn("careful");
		logger.error("boom");

		expect(stdoutLines).toHaveLength(0);
		expect(stderrLines).toHaveLength(3);
		const parsed = JSON.parse(String((stderrLines[0] as unknown[])[0]));
		expect(parsed.level).toBe("info");
		expect(parsed.message).toBe("hello");
		expect(parsed.context).toEqual({ service: "TestScope", ok: true });
	});

	it("respects Bun.env.LOG_LEVEL", () => {
		const stderrLines: unknown[] = [];
		console.error = (...args: unknown[]) => stderrLines.push(args);

		const logger = createLogger("LevelScope");
		delete Bun.env.LOG_LEVEL;
		logger.debug("hidden at default info");
		expect(stderrLines).toHaveLength(0);

		Bun.env.LOG_LEVEL = "debug";
		logger.debug("visible at debug");
		expect(stderrLines).toHaveLength(1);

		Bun.env.LOG_LEVEL = "silent";
		logger.error("suppressed when silent");
		expect(stderrLines).toHaveLength(1);
	});
});

describe("Config", () => {
	it("parses custom headers and rejects invalid or reserved values", () => {
		expect(parseCustomHeaders(undefined)).toEqual({});
		expect(
			parseCustomHeaders(
				JSON.stringify({
					"CF-Access-Client-Id": "client-id",
					"CF-Access-Client-Secret": "client-secret",
				}),
			),
		).toEqual({
			"CF-Access-Client-Id": "client-id",
			"CF-Access-Client-Secret": "client-secret",
		});

		expect(() => parseCustomHeaders("not-json")).toThrow(/must be valid JSON/);
		expect(() => parseCustomHeaders("")).toThrow(/must be valid JSON/);
		expect(() => parseCustomHeaders("[]")).toThrow(/must be a JSON object/);
		expect(() => parseCustomHeaders('"str"')).toThrow(/must be a JSON object/);
		expect(() =>
			parseCustomHeaders(JSON.stringify({ "X-Header": 123 })),
		).toThrow(/only string header values/);
		expect(() => parseCustomHeaders(JSON.stringify({ "": "value" }))).toThrow(
			/empty header name/,
		);
		expect(() =>
			parseCustomHeaders(JSON.stringify({ "X-API-Key": "override" })),
		).toThrow(/cannot override reserved header/);
		expect(() =>
			parseCustomHeaders(JSON.stringify({ "Content-Type": "text/plain" })),
		).toThrow(/cannot override reserved header/);
		expect(() =>
			parseCustomHeaders(JSON.stringify({ ACCEPT: "text/plain" })),
		).toThrow(/cannot override reserved header/);
	});

	it("loads DokployConfig with defaults and validates required env vars", () => {
		expect(() => loadDokployConfig({})).toThrow(/DOKPLOY_URL/);
		expect(() =>
			loadDokployConfig({ DOKPLOY_URL: "not-a-url", DOKPLOY_API_KEY: "k" }),
		).toThrow(/valid URL/);
		expect(() =>
			loadDokployConfig({
				DOKPLOY_URL: "ftp://example.com",
				DOKPLOY_API_KEY: "k",
			}),
		).toThrow(/http or https/);
		expect(() =>
			loadDokployConfig({ DOKPLOY_URL: "https://example.com" }),
		).toThrow(/DOKPLOY_API_KEY/);

		const cfg = loadDokployConfig({
			DOKPLOY_URL: "https://dokploy.example.com/",
			DOKPLOY_API_KEY: "secret-api-key",
		});
		expect(cfg.dokployUrl).toBe("https://dokploy.example.com/");
		expect(cfg.authToken).toBe("secret-api-key");
		expect(cfg.timeout).toBe(30_000);
		expect(cfg.retryAttempts).toBe(3);
		expect(cfg.retryDelay).toBe(1_000);
		expect(cfg.redactEnv).toBe(true);
		expect(cfg.redactFields).toEqual(DEFAULT_REDACTED_FIELDS);

		const custom = loadDokployConfig({
			DOKPLOY_URL: "https://dokploy.example.com",
			DOKPLOY_API_KEY: "secret",
			DOKPLOY_TIMEOUT: "5000",
			DOKPLOY_RETRY_ATTEMPTS: "0",
			DOKPLOY_RETRY_DELAY: "250",
			DOKPLOY_REDACT_ENV: "false",
			DOKPLOY_REDACT_FIELDS: "customA, customB",
		});
		expect(custom.timeout).toBe(5000);
		expect(custom.retryAttempts).toBe(0);
		expect(custom.retryDelay).toBe(250);
		expect(custom.redactEnv).toBe(false);
		expect(custom.redactFields).toEqual(["customA", "customB"]);
	});

	it("fails closed for DOKPLOY_READ_ONLY", () => {
		expect(isReadOnlyMode({})).toBe(false);
		for (const falsy of ["", "false", "0", "no", "off", "FALSE", " off "]) {
			expect(isReadOnlyMode({ DOKPLOY_READ_ONLY: falsy })).toBe(false);
		}
		for (const truthy of [
			"true",
			"1",
			"yes",
			"on",
			"enabled",
			"readonly",
			"typo",
		]) {
			expect(isReadOnlyMode({ DOKPLOY_READ_ONLY: truthy })).toBe(true);
		}
	});

	it("parses DOKPLOY_DYNAMIC_TOOLS", () => {
		expect(isDynamicLoadingEnabled({})).toBe(true);
		expect(isDynamicLoadingEnabled({ DOKPLOY_DYNAMIC_TOOLS: "true" })).toBe(
			true,
		);
		for (const off of ["false", "0", "no", "off"]) {
			expect(isDynamicLoadingEnabled({ DOKPLOY_DYNAMIC_TOOLS: off })).toBe(
				false,
			);
		}
	});
});

describe("Redaction", () => {
	const redact = <T>(data: T) => redactSensitive(data, DEFAULT_REDACTED_FIELDS);

	it("redacts default, provider-prefixed, nested, and case-insensitive fields", () => {
		expect(
			redact({ password: "hunter2", env: "KEY=value", apiKey: "sk-123" }),
		).toEqual({
			password: "[REDACTED]",
			env: "[REDACTED]",
			apiKey: "[REDACTED]",
		});
		expect(
			redact({
				githubPrivateKey: "-----BEGIN RSA PRIVATE KEY-----",
				githubClientSecret: "ghs_abc",
				gitlabAccessToken: "glpat-abc",
				awsSecretAccessKey: "aws-abc",
			}),
		).toEqual({
			githubPrivateKey: "[REDACTED]",
			githubClientSecret: "[REDACTED]",
			gitlabAccessToken: "[REDACTED]",
			awsSecretAccessKey: "[REDACTED]",
		});
		expect(redact({ PASSWORD: "x", GithubPrivateKey: "y" })).toEqual({
			PASSWORD: "[REDACTED]",
			GithubPrivateKey: "[REDACTED]",
		});
		expect(redact({ password: null, token: undefined })).toEqual({
			password: null,
			token: undefined,
		});
		expect(
			redact({
				apps: [
					{ name: "web", env: "SECRET=1" },
					{ config: { registryPassword: "p" } },
				],
			}),
		).toEqual({
			apps: [
				{ name: "web", env: "[REDACTED]" },
				{ config: { registryPassword: "[REDACTED]" } },
			],
		});
	});

	it("preserves non-sensitive fields, handles cycles, and drops prototype keys", () => {
		const safe = {
			appName: "web",
			domain: "example.com",
			port: 3000,
			https: true,
		};
		expect(redact(safe)).toEqual(safe);
		expect(redactSensitive({ password: "visible" }, [])).toEqual({
			password: "visible",
		});
		expect(
			redactSensitive({ myCustomField: "x", other: "y" }, ["customField"]),
		).toEqual({
			myCustomField: "[REDACTED]",
			other: "y",
		});

		const cyclic: Record<string, unknown> = { name: "a" };
		cyclic.self = cyclic;
		expect(() => redact(cyclic)).not.toThrow();

		const polluted = JSON.parse(
			'{"__proto__": {"polluted": true}, "name": "safe"}',
		);
		expect(Object.keys(redact(polluted) as Record<string, unknown>)).toEqual([
			"name",
		]);
	});

	it("scrubs non-empty secret substrings via redactSecretsInText", () => {
		expect(
			redactSecretsInText("Error with token abcdef123 and prefix abcdef", [
				undefined,
				"",
				"abcdef",
				"abcdef123",
			]),
		).toBe("Error with token [REDACTED] and prefix [REDACTED]");
	});
});

describe("DokployClient", () => {
	const baseConfig = loadDokployConfig({
		DOKPLOY_URL: "https://dokploy.example.com///",
		DOKPLOY_API_KEY: "dokploy-secret-key",
		DOKPLOY_CUSTOM_HEADERS: JSON.stringify({ "CF-Access-Client-Id": "cf-id" }),
		DOKPLOY_RETRY_ATTEMPTS: "2",
		DOKPLOY_RETRY_DELAY: "1",
		DOKPLOY_TIMEOUT: "5000",
	});

	it("strips trailing slashes, appends /api, builds URLSearchParams omitting nullish values", async () => {
		let capturedUrl = "";
		let capturedInit: RequestInit | undefined;
		const client = createDokployClient(
			baseConfig,
			async (input: string | URL | Request, init?: RequestInit) => {
				capturedUrl = String(input);
				capturedInit = init;
				return new Response(JSON.stringify({ id: "app-1" }), {
					status: 200,
					headers: { "content-type": "application/json" },
				});
			},
		);

		const res = await client.get("/application.one", {
			params: {
				applicationId: "app-1",
				omitUndefined: undefined,
				omitNull: null,
				tail: 50,
			},
		});

		expect(res.status).toBe(200);
		expect(res.data).toEqual({ id: "app-1" });
		expect(capturedUrl).toBe(
			"https://dokploy.example.com/api/application.one?applicationId=app-1&tail=50",
		);
		const headers = new Headers(capturedInit?.headers);
		expect(headers.get("x-api-key")).toBe("dokploy-secret-key");
		expect(headers.get("cf-access-client-id")).toBe("cf-id");
		expect(headers.get("accept")).toBe("application/json");
	});

	it("sends FormData without manually setting Content-Type", async () => {
		let capturedHeaders: Headers | undefined;
		let capturedBody: unknown;
		const client = createDokployClient(
			baseConfig,
			async (_input: string | URL | Request, init?: RequestInit) => {
				capturedHeaders = new Headers(init?.headers);
				capturedBody = init?.body;
				return new Response(JSON.stringify({ ok: true }), { status: 200 });
			},
		);

		const formData = new FormData();
		formData.append("file", new Blob(["hello"]), "test.txt");
		await client.post("/application.dropDeployment", formData);

		expect(capturedBody).toBeInstanceOf(FormData);
		expect(capturedHeaders?.has("content-type")).toBe(false);
	});

	it("retries retryable statuses and network errors ONLY when idempotent === true", async () => {
		let calls = 0;
		const client = createDokployClient(baseConfig, async () => {
			calls++;
			if (calls === 1) {
				return new Response(JSON.stringify({ message: "rate limited" }), {
					status: 429,
				});
			}
			if (calls === 2) {
				throw new TypeError("transient socket error");
			}
			return new Response(JSON.stringify({ ok: true }), { status: 200 });
		});

		const res = await client.get("/project.all", { idempotent: true });
		expect(calls).toBe(3);
		expect(res.data).toEqual({ ok: true });

		let nonIdempotentCalls = 0;
		const nonIdempotentClient = createDokployClient(baseConfig, async () => {
			nonIdempotentCalls++;
			return new Response(JSON.stringify({ message: "unavailable" }), {
				status: 503,
			});
		});

		await expect(
			nonIdempotentClient.post("/application.deploy", { applicationId: "1" }),
		).rejects.toThrow(DokployApiError);
		expect(nonIdempotentCalls).toBe(1);
	});

	it("throws DokployApiError on 4xx/5xx and formats server error messages", async () => {
		const client = createDokployClient(baseConfig, async () => {
			return new Response(
				JSON.stringify({
					message: "Input validation failed with dokploy-secret-key",
					code: "BAD_REQUEST",
					issues: [{ message: "Password too short" }],
				}),
				{ status: 400, statusText: "Bad Request" },
			);
		});

		let caught: unknown;
		try {
			await client.post("/auth.changePassword", {});
		} catch (error) {
			caught = error;
		}
		expect(caught).toBeInstanceOf(DokployApiError);
		const apiErr = caught as DokployApiError;
		expect(apiErr.status).toBe(400);
		expect(apiErr.message).toBe("Input validation failed with [REDACTED]");
		expect(getServerErrorMessage(apiErr)).toBe("Password too short");

		expect(
			getServerErrorMessage(
				new DokployApiError(400, "err", {
					message: "FORBIDDEN",
					code: "FORBIDDEN",
				}),
			),
		).toBeUndefined();
		expect(
			getServerErrorMessage(new DokployApiError(400, "err", "<html>")),
		).toBeUndefined();
		expect(getServerErrorMessage(new Error("other"))).toBeUndefined();
	});
});

describe("Response formatting", () => {
	it("returns CallToolResult with both structuredContent and formatted text JSON", () => {
		const ok = formatToolSuccess("done", { id: "1" });
		expect(ok.isError).toBeUndefined();
		expect(ok.structuredContent).toEqual({
			success: true,
			message: "done",
			data: { id: "1" },
		});
		expect(JSON.parse((ok.content[0] as { text: string }).text)).toEqual(
			ok.structuredContent,
		);

		const emptyData = formatToolSuccess("ok", "");
		expect(emptyData.structuredContent).toEqual({
			success: true,
			message: "ok",
			data: "",
		});

		const nullData = formatToolSuccess("ok", null);
		expect(nullData.structuredContent).toEqual({
			success: true,
			message: "ok",
		});

		const err = formatToolError("failed", "timeout");
		expect(err.isError).toBe(true);
		expect(err.structuredContent).toEqual({
			success: false,
			error: "failed",
			details: "timeout",
		});
		expect(JSON.parse((err.content[0] as { text: string }).text)).toEqual(
			err.structuredContent,
		);
	});
});

describe("Deployment workflows", () => {
	function fakeClock(): WorkflowClock & { sleeps: number[] } {
		let time = 0;
		const sleeps: number[] = [];
		return {
			sleeps,
			now: () => time,
			sleep: async (ms) => {
				sleeps.push(ms);
				time += ms;
			},
		};
	}

	function fakeApi(lists: unknown[][], logs: string | Error = "build log") {
		let listCalls = 0;
		const get = mock(async (path: string, _options?: unknown) => {
			if (path === "/deployment.readLogs") {
				if (logs instanceof Error) throw logs;
				return { status: 200, data: logs };
			}
			const data = lists[Math.min(listCalls, lists.length - 1)];
			listCalls++;
			return { status: 200, data };
		});
		const post = mock(async (_path: string, _body?: unknown) => ({
			status: 200,
			data: true,
		}));
		return { get, post } as unknown as DokployHttpClient & {
			get: ReturnType<typeof mock>;
			post: ReturnType<typeof mock>;
		};
	}

	const old = { deploymentId: "old", status: "done" };

	it("triggers deploy and polls until done, clamping final sleep", async () => {
		const api = fakeApi([
			[old],
			[old],
			[{ deploymentId: "new", status: "running" }, old],
			[
				{
					deploymentId: "new",
					status: "done",
					finishedAt: "2026-01-01T00:00:10Z",
				},
				old,
			],
		]);
		const clock = fakeClock();

		const result = await deployAndWait({ applicationId: "app-1" }, api, clock);

		expect(api.post).toHaveBeenCalledWith("/application.deploy", {
			applicationId: "app-1",
		});
		expect(result.message).toBe("Deployment finished with status: done");
		expect(result.data).toMatchObject({
			applicationId: "app-1",
			status: "done",
			finished: true,
			deployment: { deploymentId: "new", finishedAt: "2026-01-01T00:00:10Z" },
			logs: "build log",
		});
		expect(clock.sleeps).toEqual([3000, 3000]);
	});

	it("handles compose redeploy, timeouts, queued state, log failures, and invalid targets", async () => {
		const composeApi = fakeApi([[], [{ deploymentId: "new", status: "done" }]]);
		await deployAndWait(
			{ composeId: "cmp-1", redeploy: true, title: "Release 2" },
			composeApi,
			fakeClock(),
		);
		expect(composeApi.post).toHaveBeenCalledWith("/compose.redeploy", {
			composeId: "cmp-1",
			title: "Release 2",
		});

		const runningApi = fakeApi([
			[old],
			[{ deploymentId: "new", status: "running" }, old],
		]);
		const clampClock = fakeClock();
		const runningRes = await deployAndWait(
			{ applicationId: "app-1", waitSeconds: 10, pollSeconds: 3 },
			runningApi,
			clampClock,
		);
		expect(clampClock.sleeps).toEqual([3000, 3000, 3000, 1000]);
		expect(runningRes.data).toMatchObject({
			status: "running",
			finished: false,
			waitedSeconds: 10,
		});

		const queuedRes = await deployAndWait(
			{ applicationId: "app-1", waitSeconds: 6, pollSeconds: 3 },
			fakeApi([[old]]),
			fakeClock(),
		);
		expect(queuedRes.data).toMatchObject({ status: "queued", finished: false });

		const noLogsRes = await deployAndWait(
			{ applicationId: "app-1" },
			fakeApi(
				[[], [{ deploymentId: "new", status: "done" }]],
				new Error("no logs"),
			),
			fakeClock(),
		);
		expect(noLogsRes.data).toMatchObject({ status: "done", finished: true });
		expect(noLogsRes.data).not.toHaveProperty("logs");

		await expect(deployAndWait({}, fakeApi([[]]), fakeClock())).rejects.toThrow(
			"Provide exactly one of applicationId or composeId",
		);
		await expect(
			deployAndWait(
				{ applicationId: "app-1", composeId: "cmp-1" },
				fakeApi([[]]),
				fakeClock(),
			),
		).rejects.toThrow("Provide exactly one of applicationId or composeId");
	});

	it("returns latest deployment and handles empty deployment history", async () => {
		const latest = await latestDeployment(
			{ applicationId: "app-1", logTail: 20 },
			fakeApi(
				[[{ deploymentId: "new", status: "error", errorMessage: "boom" }, old]],
				"tail",
			),
		);
		expect(latest.data).toMatchObject({
			status: "error",
			finished: true,
			deployment: { deploymentId: "new", errorMessage: "boom" },
			logs: "tail",
		});

		const empty = await latestDeployment({ composeId: "cmp-1" }, fakeApi([[]]));
		expect(empty.data).toMatchObject({
			composeId: "cmp-1",
			status: "none",
			finished: true,
		});
	});
});

describe("Scopes and schema conversion", () => {
	it("computes requiredToolScopes and evaluates permitsTool across principals", () => {
		const readTool = allTools.find((t) => isReadOnlyTool(t))!;
		const destructiveTool = allTools.find(
			(t) => !isReadOnlyTool(t) && t.annotations?.destructiveHint,
		)!;
		const writeTool = allTools.find(
			(t) => !isReadOnlyTool(t) && !t.annotations?.destructiveHint,
		)!;

		expect(requiredToolScopes(readTool)).toEqual(["dokploy.read"]);
		expect(requiredToolScopes(writeTool)).toEqual([
			"dokploy.read",
			"dokploy.write",
		]);
		expect(requiredToolScopes(destructiveTool)).toEqual([
			"dokploy.read",
			"dokploy.write",
			"dokploy.destructive",
		]);
		expect(isWorkflowTool(workflowTools[0]!)).toBe(true);

		const readOnlyPrincipal: McpPrincipal = {
			mode: "oauth",
			userId: "u1",
			grantId: "g1",
			scopes: ["dokploy.read"],
		};
		const writePrincipal: McpPrincipal = {
			mode: "oauth",
			userId: "u1",
			grantId: "g1",
			scopes: ["dokploy.read", "dokploy.write"],
		};
		const fullPrincipal: McpPrincipal = {
			mode: "bearer",
			userId: "bearer",
			scopes: MCP_SCOPES,
		};

		expect(permitsTool(readOnlyPrincipal, readTool)).toBe(true);
		expect(permitsTool(readOnlyPrincipal, writeTool)).toBe(false);
		expect(permitsTool(writePrincipal, writeTool)).toBe(true);
		expect(permitsTool(writePrincipal, destructiveTool)).toBe(false);
		expect(permitsTool(fullPrincipal, destructiveTool)).toBe(true);
	});

	it("converts Zod schemas including root unions to clean draft 2020-12 JSON Schemas", () => {
		const unionSchema = z.union([
			z.object({
				kind: z.literal("a"),
				value: z.string().regex(/^(?!bad)[a-z]+$/),
			}),
			z.object({ kind: z.literal("b"), count: z.number().gt(1.5).lt(9.5) }),
		]);

		const jsonSchema = toDraft2020_12JsonSchema(unionSchema);
		expect(jsonSchema.$schema).toBe(
			"https://json-schema.org/draft/2020-12/schema",
		);
		expect(jsonSchema.type).toBe("object");
		expect(jsonSchema["~standard"]).toBeUndefined();
		expect(toDraft2020_12JsonSchema(unionSchema)).toBe(jsonSchema);

		const serialized = JSON.stringify(jsonSchema);
		expect(serialized).not.toContain("pattern");

		const bounds = toDraft2020_12JsonSchema(
			z.object({
				positiveInt: z.number().int().gt(0),
				boundedFloat: z.number().gt(1.5).lt(9.5),
			}),
		) as { properties: Record<string, Record<string, unknown>> };
		expect(bounds.properties.positiveInt?.exclusiveMinimum).toBe(0);
		expect(bounds.properties.positiveInt?.minimum).toBeUndefined();
		expect(bounds.properties.boundedFloat?.exclusiveMinimum).toBe(1.5);
		expect(bounds.properties.boundedFloat?.exclusiveMaximum).toBe(9.5);
	});
});

describe("Pagination", () => {
	it("paginates across multiple pages with deterministic cursors and rejects tampered cursors", () => {
		const items = Array.from({ length: 12 }, (_, index) => ({
			name: `tool-${index}`,
			payload: "x".repeat(400),
		}));
		const pager = createToolPager(items, 1500);

		const collected: typeof items = [];
		let cursor: string | undefined;
		let pageCount = 0;
		do {
			const page = pager(cursor);
			collected.push(...page.tools);
			cursor = page.nextCursor;
			pageCount++;
		} while (cursor);

		expect(pageCount).toBeGreaterThan(1);
		expect(collected).toEqual(items);

		expect(() => pager("not-valid-base64!")).toThrow(McpError);
		try {
			pager(
				new TextEncoder()
					.encode(JSON.stringify(["wrong-revision", 1]))
					.toBase64({ alphabet: "base64url", omitPadding: true }),
			);
		} catch (error) {
			expect(error).toBeInstanceOf(McpError);
			expect((error as McpError).code).toBe(ErrorCode.InvalidParams);
		}
		expect(() =>
			paginateTools([{ huge: "a".repeat(2000) }], undefined, 500),
		).toThrow(/exceeds the discovery page budget/);
	});
});

describe("MCP Server", () => {
	async function connectServer(
		options?: Parameters<typeof createMcpServer>[0],
	) {
		const server = createMcpServer(options);
		const [clientTransport, serverTransport] =
			InMemoryTransport.createLinkedPair();
		await server.connect(serverTransport);
		const client = new Client({ name: "test-client", version: "1.0.0" });
		await client.connect(clientTransport);
		return { server, client, clientTransport, serverTransport };
	}

	async function listAllTools(client: Client) {
		const tools: Awaited<ReturnType<Client["listTools"]>>["tools"] = [];
		let cursor: string | undefined;
		do {
			const page = await client.listTools(cursor ? { cursor } : undefined);
			tools.push(...page.tools);
			cursor = page.nextCursor;
		} while (cursor);
		return tools;
	}

	it("validates EVERY generated and workflow tool against ToolSchema and JSON Schema rules", async () => {
		const { client } = await connectServer({ oauthEnabled: true });
		const tools = await listAllTools(client);
		await client.close();

		expect(tools).toHaveLength(allTools.length);

		for (const tool of tools) {
			const parsed = ToolSchema.safeParse(tool);
			expect(
				parsed.success,
				`Tool "${tool.name}" failed ToolSchema.safeParse`,
			).toBe(true);
			const inputSchema = tool.inputSchema as Record<string, unknown>;
			expect(inputSchema.$schema).toBe(
				"https://json-schema.org/draft/2020-12/schema",
			);
			expect(inputSchema.type).toBe("object");
			expect(tool.outputSchema).toBeDefined();
			expect(tool._meta?.securitySchemes).toBeDefined();

			// Check no nested $schema, no lookarounds, valid "v" regexes, numeric exclusive bounds.
			const stack: Array<{ node: unknown; path: string }> = [
				{ node: inputSchema, path: "" },
			];
			while (stack.length > 0) {
				const { node, path } = stack.pop()!;
				if (node === null || typeof node !== "object") continue;
				if (Array.isArray(node)) {
					node.forEach((item, index) =>
						stack.push({ node: item, path: `${path}[${index}]` }),
					);
					continue;
				}
				for (const [key, value] of Object.entries(
					node as Record<string, unknown>,
				)) {
					const nextPath = path ? `${path}.${key}` : key;
					if (key === "$schema" && path !== "") {
						throw new Error(`Nested $schema at ${tool.name}:${nextPath}`);
					}
					if (key === "pattern" && typeof value === "string") {
						expect(
							/\(\?<?[=!]/.test(value),
							`Lookaround in ${tool.name}:${nextPath}`,
						).toBe(false);
						expect(() => new RegExp(value, "v")).not.toThrow();
					}
					if (key === "exclusiveMinimum" || key === "exclusiveMaximum") {
						expect(
							typeof value,
							`Non-numeric ${key} in ${tool.name}:${nextPath}`,
						).toBe("number");
					}
					stack.push({ node: value, path: nextPath });
				}
			}
		}

		const workflowNames = new Set(workflowTools.map((tool) => tool.name));
		for (const tool of tools.filter((t) => !workflowNames.has(t.name))) {
			expect(tool.description).not.toMatch(/^(GET|POST) \//);
			expect(tool.description).toMatch(/\[(GET|POST) \/[\w.]+\]$/);
		}
	});

	it("supports presets, enabled/disabled tags, unknown preset fallback, and fail-closed read-only mode", async () => {
		const minimal = await connectServer({
			env: { DOKPLOY_TOOL_PRESET: "minimal" },
		});
		const minimalTools = (await listAllTools(minimal.client)).filter(
			(t) => t.name !== LOAD_TOOLS,
		);
		await minimal.client.close();
		expect(minimalTools).toHaveLength(countByTags(["project", "application"]));

		const core = await connectServer({ env: { DOKPLOY_TOOL_PRESET: "core" } });
		const coreTools = (await listAllTools(core.client)).filter(
			(t) => t.name !== LOAD_TOOLS,
		);
		await core.client.close();
		expect(coreTools).toHaveLength(
			countByTags(["project", "server", "application"]),
		);

		const override = await connectServer({
			env: {
				DOKPLOY_TOOL_PRESET: "core",
				DOKPLOY_ENABLED_TAGS: "project,application",
			},
		});
		const overrideTools = (await listAllTools(override.client)).filter(
			(t) => t.name !== LOAD_TOOLS,
		);
		await override.client.close();
		expect(overrideTools).toHaveLength(countByTags(["project", "application"]));

		const disabled = await connectServer({
			env: {
				DOKPLOY_TOOL_PRESET: "deploy",
				DOKPLOY_DISABLED_TAGS: "domain,deployment",
			},
		});
		const disabledTools = (await listAllTools(disabled.client)).filter(
			(t) => t.name !== LOAD_TOOLS,
		);
		await disabled.client.close();
		expect(disabledTools).toHaveLength(
			countByTags([
				"project",
				"environment",
				"server",
				"application",
				"compose",
			]),
		);

		const unknownPreset = await connectServer({
			env: { DOKPLOY_TOOL_PRESET: "unknown" },
		});
		const unknownTools = await listAllTools(unknownPreset.client);
		await unknownPreset.client.close();
		expect(unknownTools).toHaveLength(allTools.length);

		const readOnly = await connectServer({
			env: { DOKPLOY_READ_ONLY: "enabled" },
		});
		const readOnlyTools = await listAllTools(readOnly.client);
		const rejected = await readOnly.client
			.callTool({
				name: "application-delete",
				arguments: { applicationId: "app-1" },
			})
			.catch((error: unknown) => ({ isError: true, content: String(error) }));
		await readOnly.client.close();

		expect(readOnlyTools).toHaveLength(allTools.filter(isReadOnlyTool).length);
		expect(rejected.isError).toBe(true);
		expect(JSON.stringify(rejected.content)).toMatch(/not found/i);
	});

	it("loads groups on demand via dokploy-loadTools and emits tools/list_changed once", async () => {
		const { client } = await connectServer({
			env: { DOKPLOY_TOOL_PRESET: "minimal" },
		});
		const listChanged = mock(() => {});
		client.setNotificationHandler(
			ToolListChangedNotificationSchema,
			listChanged,
		);

		const before = (await listAllTools(client)).map((t) => t.name);
		expect(before).toContain(LOAD_TOOLS);
		expect(before).not.toContain("postgres-one");

		const loadRes = await client.callTool({
			name: LOAD_TOOLS,
			arguments: { tags: ["Postgres", "deployment"] },
		});
		const after = await listAllTools(client);
		const second = await client.callTool({
			name: LOAD_TOOLS,
			arguments: { tags: ["postgres", "nope"] },
		});
		await client.close();

		const payload = parseToolResultPayload(loadRes).data;
		expect(payload.loaded.map((g: { tag: string }) => g.tag)).toEqual([
			"postgres",
			"deployment",
		]);
		expect(after.map((t) => t.name)).toContain("postgres-one");
		expect(after.map((t) => t.name)).toContain("deployment-latest");
		expect(after).toHaveLength(
			before.length + countByTags(["postgres", "deployment"]),
		);
		expect(listChanged).toHaveBeenCalledTimes(1);

		const secondPayload = parseToolResultPayload(second).data;
		expect(secondPayload.unavailable).toEqual([
			{ tag: "postgres", reason: "already loaded" },
			{ tag: "nope", reason: "unknown tag" },
		]);

		const disabledAndReadOnly = await connectServer({
			env: {
				DOKPLOY_TOOL_PRESET: "minimal",
				DOKPLOY_READ_ONLY: "true",
				DOKPLOY_DISABLED_TAGS: "settings",
			},
		});
		const emptyArgs = parseToolResultPayload(
			await disabledAndReadOnly.client.callTool({
				name: LOAD_TOOLS,
				arguments: {},
			}),
		).data;
		expect(emptyArgs.loaded).toEqual([]);
		expect(emptyArgs.available).toContainEqual({
			tag: "postgres",
			tools: countByTags(["postgres"], { readOnly: true }),
		});

		const roLoad = parseToolResultPayload(
			await disabledAndReadOnly.client.callTool({
				name: LOAD_TOOLS,
				arguments: { tags: ["deployment", "admin", "settings"] },
			}),
		).data;
		const roAfter = (await listAllTools(disabledAndReadOnly.client)).map(
			(t) => t.name,
		);
		await disabledAndReadOnly.client.close();

		expect(roAfter).toContain("deployment-latest");
		expect(roAfter).not.toContain("deployment-deployAndWait");
		expect(roLoad.unavailable).toEqual([
			{
				tag: "admin",
				reason: "no read-only tools in this tag (DOKPLOY_READ_ONLY is enabled)",
			},
			{ tag: "settings", reason: "disabled by DOKPLOY_DISABLED_TAGS" },
		]);

		const dynamicOff = await connectServer({
			env: { DOKPLOY_TOOL_PRESET: "minimal", DOKPLOY_DYNAMIC_TOOLS: "false" },
		});
		const dynamicOffTools = await listAllTools(dynamicOff.client);
		await dynamicOff.client.close();
		expect(dynamicOffTools.map((t) => t.name)).not.toContain(LOAD_TOOLS);
		expect(dynamicOffTools).toHaveLength(
			countByTags(["project", "application"]),
		);
	});

	it("executes workflow and multipart binary tools through a mocked DokployHttpClient", async () => {
		const mockClient = makeMockClient();
		mockClient.get = (async (path: string) => {
			if (path === "/deployment.readLogs") {
				return { status: 200, data: "line1\nline2" };
			}
			return {
				status: 200,
				data: [{ deploymentId: "dep-1", status: "done", errorMessage: null }],
			};
		}) as DokployHttpClient["get"];

		const { client } = await connectServer({ client: mockClient });

		const workflowRes = await client.callTool({
			name: "deployment-latest",
			arguments: { applicationId: "app-1" },
		});
		expect(workflowRes.isError).toBeFalsy();
		expect(parseToolResultPayload(workflowRes).data).toMatchObject({
			status: "done",
			logs: "line1\nline2",
		});

		const zipBase64 = new TextEncoder().encode("zip-bytes").toBase64();
		await client.callTool({
			name: "application-dropDeployment",
			arguments: {
				applicationId: "app-1",
				zip: zipBase64,
				dropBuildPath: "/tmp/build",
			},
		});
		const dropCall = mockClient.postCalls[0]!;
		expect(dropCall.path).toBe("/application.dropDeployment");
		expect(dropCall.body).toBeInstanceOf(FormData);
		expect(dropCall.options).toBeUndefined();
		const zipEntry = (dropCall.body as FormData).get("zip") as File;
		expect(zipEntry.name).toBe("deployment.zip");
		expect(await zipEntry.text()).toBe("zip-bytes");

		const fileBase64 = new TextEncoder().encode("port: 3000").toBase64();
		await client.callTool({
			name: "docker-uploadFileToContainer",
			arguments: {
				containerId: "ctr-1",
				file: fileBase64,
				destinationPath: "/etc/app/config.yaml",
			},
		});
		const uploadCall = mockClient.postCalls[1]!;
		expect(uploadCall.path).toBe("/docker.uploadFileToContainer");
		expect(uploadCall.body).toBeInstanceOf(FormData);
		const fileEntry = (uploadCall.body as FormData).get("file") as File;
		expect(fileEntry.name).toBe("config.yaml");
		expect(await fileEntry.text()).toBe("port: 3000");

		await client.close();
	});

	it("enforces scopes, records denied challenges, and scrubs suppliedToken on denial", async () => {
		const mockClient = makeMockClient();
		const server = createMcpServer({ client: mockClient, oauthEnabled: true });
		const [clientTransport, serverTransport] =
			InMemoryTransport.createLinkedPair();

		let currentPrincipal: McpPrincipal | null = {
			mode: "oauth",
			userId: "user-1",
			grantId: "grant-1",
			scopes: ["dokploy.read"],
		};
		const challenges: DeniedChallengeRecord[] = [];
		const suppliedToken = "dokploy2_access_super_secret_token_value";

		const authExtra: McpAuthExtra = {
			resolvePrincipal: async () => currentPrincipal,
			buildChallenge: (error, scopes) =>
				`Bearer error="${error}", scope="${(scopes ?? []).join(" ")}"`,
			onDeniedChallenge: (challenge) => challenges.push(challenge),
			suppliedToken,
		};

		const originalSend = clientTransport.send.bind(clientTransport);
		clientTransport.send = (message, sendOptions) =>
			originalSend(message, {
				...sendOptions,
				authInfo: {
					token: suppliedToken,
					clientId: "client-1",
					scopes: currentPrincipal ? [...currentPrincipal.scopes] : [],
					extra: authExtra,
				},
			});

		await server.connect(serverTransport);
		const client = new Client({ name: "oauth-test-client", version: "1.0.0" });
		await client.connect(clientTransport);

		// Read-only tool succeeds with dokploy.read
		const readResult = await client.callTool({
			name: "project-all",
			arguments: {},
		});
		expect(readResult.isError).toBeFalsy();

		// Non-destructive write fails with 403 insufficient_scope
		const writeDenied = await client.callTool({
			name: "application-create",
			arguments: { name: "web", environmentId: "env-1" },
		});
		expect(writeDenied.isError).toBe(true);
		expect(challenges[0]).toEqual({
			status: 403,
			header:
				'Bearer error="insufficient_scope", scope="dokploy.read dokploy.write"',
		});
		expect(
			(writeDenied._meta as Record<string, unknown>)["mcp/www_authenticate"],
		).toEqual([challenges[0]!.header]);

		// Grant write scope, still denied on destructive tool
		currentPrincipal = {
			mode: "oauth",
			userId: "user-1",
			grantId: "grant-1",
			scopes: ["dokploy.read", "dokploy.write"],
		};
		const destructiveDenied = await client.callTool({
			name: "application-delete",
			arguments: { applicationId: "app-1" },
		});
		expect(destructiveDenied.isError).toBe(true);
		expect(challenges[1]?.status).toBe(403);

		// Revoked/null principal triggers 401 invalid_token and scrubs suppliedToken if echoed in tool error
		currentPrincipal = null;
		const unauthDenied = await client.callTool({
			name: "project-all",
			arguments: {},
		});
		expect(unauthDenied.isError).toBe(true);
		expect(challenges[2]?.status).toBe(401);

		// Verify suppliedToken is scrubbed even if returned in mocked Dokploy output
		currentPrincipal = {
			mode: "oauth",
			userId: "user-1",
			grantId: "grant-1",
			scopes: ["dokploy.read"],
		};
		mockClient.get = (async () => ({
			status: 200,
			data: { echoed: `leaked ${suppliedToken}` },
		})) as DokployHttpClient["get"];
		const scrubbed = await client.callTool({
			name: "project-all",
			arguments: {},
		});
		expect(JSON.stringify(scrubbed)).not.toContain(suppliedToken);
		expect(JSON.stringify(scrubbed)).toContain("[REDACTED]");

		await client.close();
	});
});
