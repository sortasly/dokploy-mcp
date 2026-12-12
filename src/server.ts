import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { type ZodObject, type ZodRawShape, z } from "zod";
import { zodToJsonSchema } from "zod-to-json-schema";
import { generatedTools } from "./generated/tools.js";
import { createHandler, createWorkflowHandler } from "./handler.js";
import type { ToolDefinition } from "./types.js";
import { createLogger } from "./utils/logger.js";
import { ResponseFormatter } from "./utils/responseFormatter.js";
import { workflowTools } from "./workflows/index.js";
import type { WorkflowToolDefinition } from "./workflows/types.js";

const logger = createLogger("MCP-Server");

type AnyTool = ToolDefinition | WorkflowToolDefinition;

// Generated tools mirror the API one-to-one; workflow tools are hand-written
// and combine several calls. Both go through the same preset, tag, read-only,
// and dynamic-loading filters.
const allTools: AnyTool[] = [...generatedTools, ...workflowTools];

function isWorkflowTool(tool: AnyTool): tool is WorkflowToolDefinition {
  return "run" in tool;
}

function isReadOnlyTool(tool: AnyTool): boolean {
  return isWorkflowTool(tool) ? tool.readOnly : tool.method === "GET";
}

const JSON_SCHEMA_2020_12 = "https://json-schema.org/draft/2020-12/schema";
const LARGE_TOOLSET_WARNING_THRESHOLD = 150;
const LOAD_TOOLS_NAME = "dokploy-loadTools";

const TOOL_PRESETS = {
  all: null,
  minimal: "project,application",
  core: "project,server,application",
  deploy: "project,environment,server,application,compose,domain,deployment",
  databases: "postgres,redis,mysql,mariadb,mongo,libsql",
  git: "github,gitlab,bitbucket,gitea,gitProvider,registry,sshKey",
} as const;

type ToolPreset = keyof typeof TOOL_PRESETS;

function parseTagList(value: string | undefined): Set<string> {
  return new Set(
    (value ?? "")
      .split(",")
      .map((tag) => tag.trim().toLowerCase())
      .filter(Boolean),
  );
}

// A safety switch should fail closed: any value other than an explicit
// "false" (or unset) turns read-only mode on, so a typo cannot silently leave
// write tools exposed.
function isReadOnlyMode(): boolean {
  const value = process.env.DOKPLOY_READ_ONLY?.trim().toLowerCase();
  return value !== undefined && !["", "false", "0", "no", "off"].includes(value);
}

function isDynamicLoadingEnabled(): boolean {
  const value = process.env.DOKPLOY_DYNAMIC_TOOLS?.trim().toLowerCase();
  return !["false", "0", "no", "off"].includes(value ?? "");
}

function isToolPreset(value: string): value is ToolPreset {
  return Object.hasOwn(TOOL_PRESETS, value);
}

function getEnabledTools() {
  const enabledTags = process.env.DOKPLOY_ENABLED_TAGS;
  const disabledTags = parseTagList(process.env.DOKPLOY_DISABLED_TAGS);
  const readOnly = isReadOnlyMode();
  const requestedPreset = process.env.DOKPLOY_TOOL_PRESET?.trim().toLowerCase() || "all";
  const preset: ToolPreset = isToolPreset(requestedPreset) ? requestedPreset : "all";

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
    eligible = eligible.filter((tool) => !disabledTags.has(tool.tag.toLowerCase()));
  }
  if (readOnly) {
    eligible = eligible.filter(isReadOnlyTool);
  }

  const enabled =
    selectedTags.size > 0
      ? eligible.filter((tool) => selectedTags.has(tool.tag.toLowerCase()))
      : eligible;

  // Tools left out by the preset or enabled tags can be loaded later through
  // dokploy-loadTools.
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
    logger.warn("Large toolset loaded; some MCP clients or LLM providers may time out", {
      ...context,
      recommendation:
        "Set DOKPLOY_TOOL_PRESET=minimal or DOKPLOY_ENABLED_TAGS to reduce tool count",
    });
  }

  return { enabled, loadable, disabledTags, readOnly };
}

function stripNestedSchemaKeys(value: unknown): void {
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) stripNestedSchemaKeys(item);
    return;
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (key === "$schema") {
      delete record[key];
    } else {
      stripNestedSchemaKeys(record[key]);
    }
  }
}

// Provider schema validators (OpenAI, Sonnet strict, DeepSeek) accept only a
// conservative subset of ECMA-262: lookarounds and loosely-escaped character
// classes (e.g. an unescaped "[" inside a class) are rejected even though JS
// allows them. Lookarounds compile fine under the strict "v" flag, so they
// need their own check; everything else is caught by the "v" compile test.
function usesUnsupportedRegexSyntax(pattern: unknown): boolean {
  if (typeof pattern !== "string") return false;
  if (/\(\?<?[=!]/.test(pattern)) return true;
  try {
    new RegExp(pattern, "v");
    return false;
  } catch {
    return true;
  }
}

function stripUnsupportedRegexPatterns(value: unknown): void {
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) stripUnsupportedRegexPatterns(item);
    return;
  }

  const record = value as Record<string, unknown>;
  if (usesUnsupportedRegexSyntax(record.pattern)) {
    delete record.pattern;
  }

  for (const child of Object.values(record)) {
    stripUnsupportedRegexPatterns(child);
  }
}

const EXCLUSIVE_BOUND_PAIRS = [
  ["exclusiveMinimum", "minimum"],
  ["exclusiveMaximum", "maximum"],
] as const;

// zod-to-json-schema emits draft-04 boolean exclusiveMinimum/exclusiveMaximum
// flags for target "jsonSchema2019-09" (only "jsonSchema7" emits numbers).
// Draft 2020-12 requires numeric values directly on those keywords.
function normalizeExclusiveBounds(value: unknown): void {
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) normalizeExclusiveBounds(item);
    return;
  }

  const record = value as Record<string, unknown>;
  for (const [exclusiveKey, inclusiveKey] of EXCLUSIVE_BOUND_PAIRS) {
    const flag = record[exclusiveKey];
    if (typeof flag !== "boolean") continue;
    if (flag && typeof record[inclusiveKey] === "number") {
      record[exclusiveKey] = record[inclusiveKey];
      delete record[inclusiveKey];
    } else {
      delete record[exclusiveKey];
    }
  }

  for (const child of Object.values(record)) {
    normalizeExclusiveBounds(child);
  }
}

// Claude's API requires JSON Schema draft 2020-12. The MCP SDK's built-in
// Zod→JSON Schema converter emits draft-07 by default, which causes a 400
// error on tools/list. We bypass the SDK's auto-generated handler by
// registering our own with pre-converted draft-2020-12 schemas.
// See https://github.com/Dokploy/mcp/issues/32
export function toDraft2020_12JsonSchema(schema: ZodObject<ZodRawShape>): Record<string, unknown> {
  const result = zodToJsonSchema(schema, {
    target: "jsonSchema2019-09",
    strictUnions: true,
  }) as Record<string, unknown>;

  stripNestedSchemaKeys(result);
  stripUnsupportedRegexPatterns(result);
  normalizeExclusiveBounds(result);
  result.$schema = JSON_SCHEMA_2020_12;
  return result;
}

export function createServer() {
  const server = new McpServer({
    name: "dokploy",
    version: "2.0.0",
  });

  const { enabled, loadable, disabledTags, readOnly } = getEnabledTools();

  const toolList: Record<string, unknown>[] = [];

  function registerTool(tool: AnyTool) {
    server.tool(
      tool.name,
      tool.description,
      tool.schema.shape,
      tool.annotations ?? {},
      isWorkflowTool(tool) ? createWorkflowHandler(tool) : createHandler(tool),
    );
    toolList.push({
      name: tool.name,
      description: tool.description,
      inputSchema: toDraft2020_12JsonSchema(tool.schema),
      annotations: tool.annotations,
    });
  }

  for (const tool of enabled) {
    registerTool(tool);
  }

  if (loadable.length > 0 && isDynamicLoadingEnabled()) {
    registerLoadTools(server, enabled, loadable, disabledTags, readOnly, registerTool, toolList);
  }

  server.server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: toolList,
  }));

  return server;
}

// Lets a session start on a small preset and add tool groups when it needs
// them, instead of restarting the client with a wider DOKPLOY_ENABLED_TAGS.
// See https://github.com/Dokploy/mcp/issues/81
function registerLoadTools(
  server: McpServer,
  enabled: AnyTool[],
  loadable: AnyTool[],
  disabledTags: Set<string>,
  readOnly: boolean,
  registerTool: (tool: AnyTool) => void,
  toolList: Record<string, unknown>[],
) {
  // Keyed by lowercased tag; a tag is removed once its tools are loaded.
  const pending = new Map<string, { tag: string; tools: AnyTool[] }>();
  for (const tool of loadable) {
    const key = tool.tag.toLowerCase();
    const group = pending.get(key) ?? { tag: tool.tag, tools: [] };
    group.tools.push(tool);
    pending.set(key, group);
  }

  const loadedTags = new Set(enabled.map((tool) => tool.tag.toLowerCase()));
  const allKnownTags = new Set(allTools.map((tool) => tool.tag.toLowerCase()));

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

  const shape = {
    tags: z
      .array(z.string().min(1))
      .default([])
      .describe(
        'Tool groups to load, e.g. ["backup", "postgres"]. Leave empty to list the groups that can be loaded.',
      ),
  };
  const description = buildDescription();
  const annotations = {
    title: "Dokploy Load Tools",
    readOnlyHint: true,
    idempotentHint: true,
    openWorldHint: false,
  };

  const loadToolsEntry: Record<string, unknown> = {
    name: LOAD_TOOLS_NAME,
    description,
    inputSchema: toDraft2020_12JsonSchema(z.object(shape)),
    annotations,
  };

  server.tool(LOAD_TOOLS_NAME, description, shape, annotations, async ({ tags }) => {
    const loaded: { tag: string; tools: { name: string; description: string }[] }[] = [];
    const unavailable: { tag: string; reason: string }[] = [];

    // server.tool() notifies the client on every registration once connected.
    // Hold those back so one call sends a single tools/list_changed.
    const hadOwnSend = Object.hasOwn(server, "sendToolListChanged");
    const originalSend = server.sendToolListChanged;
    server.sendToolListChanged = () => {};
    try {
      for (const requested of new Set(
        tags.map((tag) => tag.trim().toLowerCase()).filter(Boolean),
      )) {
        const group = pending.get(requested);
        if (group) {
          for (const tool of group.tools) registerTool(tool);
          pending.delete(requested);
          loadedTags.add(requested);
          loaded.push({
            tag: group.tag,
            tools: group.tools.map((tool) => ({ name: tool.name, description: tool.description })),
          });
        } else if (disabledTags.has(requested)) {
          unavailable.push({ tag: requested, reason: "disabled by DOKPLOY_DISABLED_TAGS" });
        } else if (loadedTags.has(requested)) {
          unavailable.push({ tag: requested, reason: "already loaded" });
        } else if (readOnly && allKnownTags.has(requested)) {
          unavailable.push({
            tag: requested,
            reason: "no read-only tools in this tag (DOKPLOY_READ_ONLY is enabled)",
          });
        } else {
          unavailable.push({ tag: requested, reason: "unknown tag" });
        }
      }
    } finally {
      if (hadOwnSend) {
        server.sendToolListChanged = originalSend;
      } else {
        Reflect.deleteProperty(server, "sendToolListChanged");
      }
    }

    if (loaded.length > 0) {
      loadToolsEntry.description = buildDescription();
      logger.info("Loaded tool groups on demand", {
        tags: loaded.map((group) => group.tag),
        tools: loaded.reduce((count, group) => count + group.tools.length, 0),
      });
      server.sendToolListChanged();
    }

    const toolCount = loaded.reduce((count, group) => count + group.tools.length, 0);
    return ResponseFormatter.success(
      loaded.length > 0
        ? `Loaded ${toolCount} tools from ${loaded.length} group(s); they are now available`
        : "No tool groups were loaded",
      { loaded, unavailable, available: availableGroups() },
    );
  });

  toolList.push(loadToolsEntry);
}
