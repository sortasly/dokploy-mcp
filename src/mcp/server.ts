import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
	CallToolRequestSchema,
	type CallToolResult,
	ErrorCode,
	ListToolsRequestSchema,
	McpError,
} from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import {
	isDynamicLoadingEnabled,
	isReadOnlyMode,
	loadDokployConfig,
	loadRedactionConfig,
} from "../config.ts";
import {
	createDokployClient,
	DokployApiError,
	getServerErrorMessage,
} from "../client/dokployClient.ts";
import { redactSecretsInText, redactSensitive } from "../client/redact.ts";
import { formatToolError, formatToolSuccess } from "../client/response.ts";
import { generatedTools } from "../generated/tools.ts";
import { createLogger } from "../logger.ts";
import {
	type AnyTool,
	type DokployHttpClient,
	MCP_SCOPES,
	type McpPrincipal,
	type McpScope,
	type ToolAnnotations,
	type ToolDefinition,
} from "../types.ts";
import { workflowTools } from "../workflows/index.ts";
import { createToolPager, type DiscoveryPage } from "./pagination.ts";
import { toDraft2020_12JsonSchema } from "./schema.ts";
import {
	isReadOnlyTool,
	isWorkflowTool,
	permitsScopes,
	requiredToolScopes,
} from "./scopes.ts";

const logger = createLogger("MCP-Server");

const LARGE_TOOLSET_WARNING_THRESHOLD = 150;
const LOAD_TOOLS_NAME = "dokploy-loadTools";
const READ_SCOPES: readonly McpScope[] = ["dokploy.read"];

const TOOL_PRESETS = {
	all: null,
	minimal: "project,application",
	core: "project,server,application",
	deploy: "project,environment,server,application,compose,domain,deployment",
	databases: "postgres,redis,mysql,mariadb,mongo,libsql",
	git: "github,gitlab,bitbucket,gitea,gitProvider,registry,sshKey",
} as const;

type ToolPreset = keyof typeof TOOL_PRESETS;

const TOOL_OUTPUT_SCHEMA: Record<string, unknown> = {
	$schema: "https://json-schema.org/draft/2020-12/schema",
	type: "object",
	properties: {
		success: { type: "boolean" },
		message: { type: "string" },
		data: {},
		error: { type: "string" },
		details: { type: "string" },
	},
	required: ["success"],
	additionalProperties: true,
};

export interface DeniedChallengeRecord {
	status: 401 | 403;
	header: string;
}

export type McpAuthExtra = {
	resolvePrincipal: () => Promise<McpPrincipal | null>;
	buildChallenge?: (
		error: "invalid_token" | "insufficient_scope",
		scopes?: readonly McpScope[],
	) => string | undefined;
	onDeniedChallenge?: (challenge: DeniedChallengeRecord) => void;
	suppliedToken?: string;
};

export interface CreateMcpServerOptions {
	env?: Record<string, string | undefined>;
	client?: DokployHttpClient;
	oauthEnabled?: boolean;
	defaultPrincipal?: McpPrincipal;
}

interface ListedToolDescriptor {
	name: string;
	description: string;
	inputSchema: Record<string, unknown>;
	outputSchema: Record<string, unknown>;
	annotations?: ToolAnnotations;
	securitySchemes?: Array<{ type: "oauth2"; scopes: McpScope[] }>;
	_meta?: Record<string, unknown>;
}

const allTools: AnyTool[] = [...generatedTools, ...workflowTools];

function parseTagList(value: string | undefined): Set<string> {
	return new Set(
		(value ?? "")
			.split(",")
			.map((tag) => tag.trim().toLowerCase())
			.filter(Boolean),
	);
}

function isToolPreset(value: string): value is ToolPreset {
	return Object.hasOwn(TOOL_PRESETS, value);
}

function getEnabledTools(env: Record<string, string | undefined>) {
	const enabledTags = env.DOKPLOY_ENABLED_TAGS;
	const disabledTags = parseTagList(env.DOKPLOY_DISABLED_TAGS);
	const readOnly = isReadOnlyMode(env);
	const requestedPreset =
		env.DOKPLOY_TOOL_PRESET?.trim().toLowerCase() || "all";
	const preset: ToolPreset = isToolPreset(requestedPreset)
		? requestedPreset
		: "all";

	if (!isToolPreset(requestedPreset)) {
		logger.warn("Unknown tool preset, falling back to all tools", {
			requestedPreset,
			availablePresets: Object.keys(TOOL_PRESETS),
		});
	}

	let selectedTags = parseTagList(enabledTags);
	const source = selectedTags.size > 0 ? "enabled-tags" : "preset";

	if (selectedTags.size === 0) {
		selectedTags = parseTagList(TOOL_PRESETS[preset] ?? undefined);
	}

	// Apply hard exclusions first so neither startup tools nor on-demand loading
	// can bypass DOKPLOY_DISABLED_TAGS or DOKPLOY_READ_ONLY.
	let eligible = allTools;
	if (disabledTags.size > 0) {
		eligible = eligible.filter(
			(tool) => !disabledTags.has(tool.tag.toLowerCase()),
		);
	}
	if (readOnly) {
		eligible = eligible.filter(isReadOnlyTool);
	}

	const enabled =
		selectedTags.size > 0
			? eligible.filter((tool) => selectedTags.has(tool.tag.toLowerCase()))
			: eligible;

	const enabledSet = new Set(enabled);
	const loadable = eligible.filter((tool) => !enabledSet.has(tool));

	const context = {
		total: allTools.length,
		loaded: enabled.length,
		source,
		preset,
		enabledTags: [...selectedTags],
		disabledTags: [...disabledTags],
		readOnly,
	};

	logger.info("Loaded tools", context);

	if (enabled.length > LARGE_TOOLSET_WARNING_THRESHOLD) {
		logger.warn(
			"Large toolset loaded; some MCP clients or LLM providers may time out",
			{
				...context,
				recommendation:
					"Set DOKPLOY_TOOL_PRESET=minimal or DOKPLOY_ENABLED_TAGS to reduce tool count",
			},
		);
	}

	return { enabled, loadable, disabledTags, readOnly };
}

function scrubSecretsInValue(
	value: unknown,
	secrets: readonly (string | undefined)[],
	seen: WeakSet<object> = new WeakSet(),
): unknown {
	if (typeof value === "string") {
		return redactSecretsInText(value, secrets);
	}
	if (value === null || typeof value !== "object") {
		return value;
	}
	if (seen.has(value)) {
		return value;
	}
	seen.add(value);
	if (Array.isArray(value)) {
		return value.map((item) => scrubSecretsInValue(item, secrets, seen));
	}
	const out: Record<string, unknown> = {};
	for (const [key, child] of Object.entries(value)) {
		out[key] = scrubSecretsInValue(child, secrets, seen);
	}
	return out;
}

function finaliseResult(
	result: CallToolResult,
	secrets: readonly (string | undefined)[],
): CallToolResult {
	if (
		!secrets.some((secret) => typeof secret === "string" && secret.length > 0)
	) {
		return result;
	}
	const scrubbedContent = result.content.map((item) =>
		item.type === "text"
			? { ...item, text: redactSecretsInText(item.text, secrets) }
			: item,
	);
	const scrubbedStructured = result.structuredContent
		? (scrubSecretsInValue(result.structuredContent, secrets) as Record<
				string,
				unknown
			>)
		: undefined;
	return {
		...result,
		content: scrubbedContent,
		...(scrubbedStructured ? { structuredContent: scrubbedStructured } : {}),
	};
}

function formatExecutionError(
	toolName: string,
	error: unknown,
): CallToolResult {
	if (error instanceof DokployApiError) {
		if (error.status === 401) {
			return formatToolError(
				`Authentication failed for ${toolName}`,
				"Please check your DOKPLOY_API_KEY configuration",
			);
		}
		if (error.status === 404) {
			return formatToolError(
				"Resource not found",
				`The requested resource for ${toolName} could not be found`,
			);
		}
		const serverMessage = getServerErrorMessage(error);
		if (serverMessage) {
			return formatToolError(serverMessage);
		}
		return formatToolError(
			`Failed to execute ${toolName}`,
			`Error: ${error.message}`,
		);
	}

	if (error instanceof Error) {
		if (
			error.message.includes("401") ||
			error.message.includes("Unauthorized")
		) {
			return formatToolError(
				`Authentication failed for ${toolName}`,
				"Please check your DOKPLOY_API_KEY configuration",
			);
		}
		if (error.message.includes("404") || error.message.includes("Not Found")) {
			return formatToolError(
				"Resource not found",
				`The requested resource for ${toolName} could not be found`,
			);
		}
		return formatToolError(
			`Failed to execute ${toolName}`,
			`Error: ${error.message}`,
		);
	}

	return formatToolError(
		`Failed to execute ${toolName}`,
		"Error: Unknown error",
	);
}

function buildMultipartFormData(
	input: Record<string, unknown>,
	binaryFields: string[],
): FormData {
	const formData = new FormData();
	const binarySet = new Set(binaryFields);

	for (const [key, value] of Object.entries(input)) {
		if (value === undefined || value === null) continue;
		if (binarySet.has(key) && typeof value === "string") {
			const filename =
				key === "zip"
					? "deployment.zip"
					: typeof input.destinationPath === "string"
						? input.destinationPath.split("/").pop() || key
						: key;
			const bytes = Uint8Array.fromBase64(value);
			formData.append(key, new Blob([bytes]), filename);
		} else {
			formData.append(key, String(value));
		}
	}

	return formData;
}

function summariseBinaryFields(
	input: Record<string, unknown>,
	binaryFields: string[] | undefined,
): Record<string, unknown> {
	if (!binaryFields || binaryFields.length === 0) return input;
	const copy = { ...input };
	for (const field of binaryFields) {
		if (typeof copy[field] === "string") {
			copy[field] = `[base64:${(copy[field] as string).length} chars]`;
		}
	}
	return copy;
}

function buildDescriptor(
	name: string,
	description: string,
	schema: z.ZodType,
	annotations: ToolAnnotations | undefined,
	scopes: readonly McpScope[],
	oauthEnabled: boolean,
): ListedToolDescriptor {
	const securitySchemes = oauthEnabled
		? [{ type: "oauth2" as const, scopes: [...scopes] }]
		: undefined;
	return {
		name,
		description,
		inputSchema: toDraft2020_12JsonSchema(schema),
		outputSchema: TOOL_OUTPUT_SCHEMA,
		...(annotations ? { annotations } : {}),
		...(securitySchemes
			? {
					securitySchemes,
					_meta: { securitySchemes },
				}
			: {}),
	};
}

function formatZodIssues(error: z.ZodError): string {
	return error.issues
		.map((issue) => {
			const path = issue.path.length > 0 ? `${issue.path.join(".")}: ` : "";
			return `${path}${issue.message}`;
		})
		.join("; ");
}

export function createMcpServer(options: CreateMcpServerOptions = {}): Server {
	const env = options.env ?? Bun.env;
	const oauthEnabled = options.oauthEnabled === true;

	const server = new Server(
		{ name: "dokploy", version: "1.0.0" },
		{ capabilities: { tools: { listChanged: true } } },
	);

	const { enabled, loadable, disabledTags, readOnly } = getEnabledTools(env);
	const defaultPrincipal: McpPrincipal = options.defaultPrincipal ?? {
		mode: "stdio",
		userId: "stdio",
		scopes: readOnly ? READ_SCOPES : MCP_SCOPES,
	};

	const loadedByName = new Map<string, AnyTool>();
	const descriptors: ListedToolDescriptor[] = [];
	let cachedPager:
		((cursor: unknown) => DiscoveryPage<ListedToolDescriptor>) | undefined;

	function invalidateListCache(): void {
		cachedPager = undefined;
	}

	function registerTool(tool: AnyTool): void {
		loadedByName.set(tool.name, tool);
		descriptors.push(
			buildDescriptor(
				tool.name,
				tool.description,
				tool.schema,
				tool.annotations,
				requiredToolScopes(tool),
				oauthEnabled,
			),
		);
		invalidateListCache();
	}

	for (const tool of enabled) {
		registerTool(tool);
	}

	let loadToolsEntry: ListedToolDescriptor | undefined;
	let runLoadTools:
		((input: Record<string, unknown>) => Promise<CallToolResult>) | undefined;
	let loadToolsSchema: z.ZodType | undefined;

	if (loadable.length > 0 && isDynamicLoadingEnabled(env)) {
		const pending = new Map<string, { tag: string; tools: AnyTool[] }>();
		for (const tool of loadable) {
			const key = tool.tag.toLowerCase();
			const group = pending.get(key) ?? { tag: tool.tag, tools: [] };
			group.tools.push(tool);
			pending.set(key, group);
		}

		const loadedTags = new Set(enabled.map((tool) => tool.tag.toLowerCase()));
		const allKnownTags = new Set(
			allTools.map((tool) => tool.tag.toLowerCase()),
		);

		const availableGroups = () =>
			[...pending.values()]
				.map((group) => ({ tag: group.tag, tools: group.tools.length }))
				.sort((a, b) => a.tag.localeCompare(b.tag));

		const readOnlyNote = readOnly
			? " Read-only mode is active, so only read-only tools will be loaded."
			: "";

		const buildDescription = () => {
			const available = availableGroups();
			const availableText =
				available.length > 0
					? `Available now: ${available.map((group) => group.tag).join(", ")}.`
					: "All available tool groups are already loaded.";
			return `Load more Dokploy tool groups into this session. Only part of the Dokploy API is loaded at startup; call this with the tags you need and the new tools become available.${readOnlyNote} Call it with no tags to list what can be loaded. ${availableText}`;
		};

		const schema = z.object({
			tags: z
				.array(z.string().min(1))
				.default([])
				.describe(
					'Tool groups to load, e.g. ["backup", "postgres"]. Leave empty to list the groups that can be loaded.',
				),
		});

		const annotations: ToolAnnotations = {
			title: "Dokploy Load Tools",
			readOnlyHint: true,
			idempotentHint: true,
			openWorldHint: false,
		};

		loadToolsSchema = schema;
		loadToolsEntry = buildDescriptor(
			LOAD_TOOLS_NAME,
			buildDescription(),
			schema,
			annotations,
			READ_SCOPES,
			oauthEnabled,
		);
		descriptors.push(loadToolsEntry);
		invalidateListCache();

		runLoadTools = async (
			input: Record<string, unknown>,
		): Promise<CallToolResult> => {
			const tags = Array.isArray(input.tags) ? (input.tags as string[]) : [];
			const loaded: {
				tag: string;
				tools: { name: string; description: string }[];
			}[] = [];
			const unavailable: { tag: string; reason: string }[] = [];

			for (const requested of new Set(
				tags.map((tag) => tag.trim().toLowerCase()).filter(Boolean),
			)) {
				const group = pending.get(requested);
				if (group) {
					for (const tool of group.tools) {
						registerTool(tool);
					}
					pending.delete(requested);
					loadedTags.add(requested);
					loaded.push({
						tag: group.tag,
						tools: group.tools.map((tool) => ({
							name: tool.name,
							description: tool.description,
						})),
					});
				} else if (disabledTags.has(requested)) {
					unavailable.push({
						tag: requested,
						reason: "disabled by DOKPLOY_DISABLED_TAGS",
					});
				} else if (loadedTags.has(requested)) {
					unavailable.push({ tag: requested, reason: "already loaded" });
				} else if (readOnly && allKnownTags.has(requested)) {
					unavailable.push({
						tag: requested,
						reason:
							"no read-only tools in this tag (DOKPLOY_READ_ONLY is enabled)",
					});
				} else {
					unavailable.push({ tag: requested, reason: "unknown tag" });
				}
			}

			if (loaded.length > 0) {
				if (loadToolsEntry) {
					loadToolsEntry.description = buildDescription();
				}
				invalidateListCache();
				logger.info("Loaded tool groups on demand", {
					tags: loaded.map((group) => group.tag),
					tools: loaded.reduce((count, group) => count + group.tools.length, 0),
				});
				await server.sendToolListChanged();
			}

			const toolCount = loaded.reduce(
				(count, group) => count + group.tools.length,
				0,
			);
			return formatToolSuccess(
				loaded.length > 0
					? `Loaded ${toolCount} tools from ${loaded.length} group(s); they are now available`
					: "No tool groups were loaded",
				{ loaded, unavailable, available: availableGroups() },
			);
		};
	}

	let lazyClient: DokployHttpClient | undefined = options.client;
	let dokploySecrets: string[] = [];

	function resolveClient(): DokployHttpClient {
		if (lazyClient) return lazyClient;
		const config = loadDokployConfig(env);
		dokploySecrets = [config.authToken, ...Object.values(config.customHeaders)];
		lazyClient = createDokployClient(config);
		return lazyClient;
	}

	server.setRequestHandler(ListToolsRequestSchema, async (request) => {
		if (!cachedPager) {
			cachedPager = createToolPager(descriptors);
		}
		const page = cachedPager(request.params?.cursor);
		return page as unknown as { tools: never[]; nextCursor?: string };
	});

	server.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
		const toolName = request.params.name;
		const isLoadTools =
			toolName === LOAD_TOOLS_NAME &&
			runLoadTools !== undefined &&
			loadToolsSchema !== undefined;
		const tool = isLoadTools ? undefined : loadedByName.get(toolName);

		if (!isLoadTools && !tool) {
			throw new McpError(
				ErrorCode.InvalidParams,
				`Tool "${toolName}" not found. Refresh the tool list.`,
			);
		}

		const authExtra = extra.authInfo?.extra as McpAuthExtra | undefined;
		const secrets = (): readonly (string | undefined)[] => [
			authExtra?.suppliedToken,
			...dokploySecrets,
		];

		const requiredScopes = isLoadTools
			? READ_SCOPES
			: requiredToolScopes(tool!);
		const principal = authExtra
			? await authExtra.resolvePrincipal()
			: defaultPrincipal;

		if (!principal) {
			const challenge = authExtra?.buildChallenge?.(
				"invalid_token",
				requiredScopes,
			);
			if (challenge) {
				authExtra?.onDeniedChallenge?.({ status: 401, header: challenge });
			}
			const denied = formatToolError(
				"Authentication required",
				"Valid credentials are required to execute this tool",
			);
			return finaliseResult(
				challenge
					? { ...denied, _meta: { "mcp/www_authenticate": [challenge] } }
					: denied,
				secrets(),
			);
		}

		if (!permitsScopes(principal, requiredScopes)) {
			const challenge = authExtra?.buildChallenge?.(
				"insufficient_scope",
				requiredScopes,
			);
			if (challenge) {
				authExtra?.onDeniedChallenge?.({ status: 403, header: challenge });
			}
			const denied = formatToolError(
				"Insufficient scope",
				`Required scopes: ${requiredScopes.join(", ")}`,
			);
			return finaliseResult(
				challenge
					? { ...denied, _meta: { "mcp/www_authenticate": [challenge] } }
					: denied,
				secrets(),
			);
		}

		const rawArgs = request.params.arguments ?? {};
		const schema = isLoadTools ? loadToolsSchema! : tool!.schema;
		const parsed = schema.safeParse(rawArgs);
		if (!parsed.success) {
			return finaliseResult(
				formatToolError(
					"Invalid tool arguments",
					formatZodIssues(parsed.error),
				),
				secrets(),
			);
		}

		const input = (parsed.data ?? {}) as Record<string, unknown>;
		const { redactEnv, redactFields } = loadRedactionConfig(env);
		const redact = <T>(value: T): T =>
			redactEnv ? redactSensitive(value, redactFields) : value;

		if (isLoadTools) {
			try {
				logger.info(`Executing tool: ${LOAD_TOOLS_NAME}`, {
					input: redact(input),
				});
				return finaliseResult(await runLoadTools!(input), secrets());
			} catch (error) {
				logger.error(`Tool execution failed: ${LOAD_TOOLS_NAME}`, {
					error: error instanceof Error ? error.message : "Unknown error",
				});
				return finaliseResult(
					formatExecutionError(LOAD_TOOLS_NAME, error),
					secrets(),
				);
			}
		}

		const activeTool = tool!;
		try {
			const client = resolveClient();
			if (isWorkflowTool(activeTool)) {
				logger.info(`Executing workflow tool: ${activeTool.name}`, {
					input: redact(input),
				});
				const result = await activeTool.run(input, client);
				return finaliseResult(
					formatToolSuccess(result.message, redact(result.data)),
					secrets(),
				);
			}

			const genTool = activeTool as ToolDefinition;
			logger.info(`Executing tool: ${genTool.name}`, {
				input: redact(summariseBinaryFields(input, genTool.binaryFields)),
			});

			const response =
				genTool.method === "GET"
					? await client.get(genTool.path, { params: input, idempotent: true })
					: genTool.binaryFields && genTool.binaryFields.length > 0
						? await client.post(
								genTool.path,
								buildMultipartFormData(input, genTool.binaryFields),
							)
						: await client.post(genTool.path, input);

			return finaliseResult(
				formatToolSuccess(
					`${genTool.name} completed successfully`,
					redact(response.data),
				),
				secrets(),
			);
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unknown error";
			logger.error(`Tool execution failed: ${activeTool.name}`, {
				error: redactSecretsInText(message, secrets()),
			});
			return finaliseResult(
				formatExecutionError(activeTool.name, error),
				secrets(),
			);
		}
	});

	return server;
}
