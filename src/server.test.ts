import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ToolListChangedNotificationSchema } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";

// Mock apiClient before server.ts is imported because it calls getClientConfig()
// at module level, which requires DOKPLOY_URL and DOKPLOY_API_KEY env vars.
vi.mock("./utils/apiClient.js", () => ({
  default: { get: vi.fn(), post: vi.fn() },
  setAuthToken: vi.fn(),
  clearAuthToken: vi.fn(),
}));

const { createServer, toDraft2020_12JsonSchema } = await import("./server.js");
const { generatedTools } = await import("./generated/tools.js");
const { workflowTools } = await import("./workflows/index.js");
const apiClient = (await import("./utils/apiClient.js")).default;

const LOAD_TOOLS = "dokploy-loadTools";
const allTools = [...generatedTools, ...workflowTools];

function isReadOnly(tool: (typeof allTools)[number]): boolean {
  return "run" in tool ? tool.readOnly : tool.method === "GET";
}

function countByTags(tags: string[], options?: { readOnly?: boolean }): number {
  const wanted = new Set(tags.map((tag) => tag.toLowerCase()));
  return allTools.filter(
    (tool) => wanted.has(tool.tag.toLowerCase()) && (!options?.readOnly || isReadOnly(tool)),
  ).length;
}

describe("MCP server tools/list", () => {
  const toolsetEnvVars = [
    "DOKPLOY_ENABLED_TAGS",
    "DOKPLOY_DISABLED_TAGS",
    "DOKPLOY_TOOL_PRESET",
    "DOKPLOY_READ_ONLY",
    "DOKPLOY_DYNAMIC_TOOLS",
    "DOKPLOY_URL",
    "DOKPLOY_API_KEY",
  ];

  afterEach(() => {
    for (const envVar of toolsetEnvVars) {
      delete process.env[envVar];
    }
    vi.clearAllMocks();
  });

  async function connect() {
    const server = createServer();
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    const client = new Client({ name: "test-client", version: "1.0.0" });
    await client.connect(clientTransport);
    return client;
  }

  async function getToolList() {
    const client = await connect();
    const { tools } = await client.listTools();
    await client.close();
    return tools;
  }

  // The toolset without the dokploy-loadTools meta-tool, which is listed
  // whenever a preset or tag filter leaves tools unloaded.
  async function getApiToolList() {
    return (await getToolList()).filter((tool) => tool.name !== LOAD_TOOLS);
  }

  function parseResult(result: Awaited<ReturnType<Client["callTool"]>>) {
    return JSON.parse((result.content as { text: string }[])[0]?.text ?? "{}");
  }

  it("returns tools", async () => {
    const tools = await getToolList();
    expect(tools.length).toBeGreaterThan(0);
  });

  it("returns all tools by default", async () => {
    const tools = await getToolList();
    expect(tools).toHaveLength(allTools.length);
  });

  it("supports DOKPLOY_TOOL_PRESET=minimal for clients sensitive to large toolsets", async () => {
    process.env.DOKPLOY_TOOL_PRESET = "minimal";

    const tools = await getApiToolList();
    const tags = new Set(tools.map((tool) => tool.name.split("-")[0]));

    expect(tools).toHaveLength(countByTags(["project", "application"]));
    expect(tags).toEqual(new Set(["application", "project"]));
  });

  it("supports DOKPLOY_TOOL_PRESET=core for common application workflows", async () => {
    process.env.DOKPLOY_TOOL_PRESET = "core";

    const tools = await getApiToolList();
    const tags = new Set(tools.map((tool) => tool.name.split("-")[0]));

    expect(tools).toHaveLength(countByTags(["project", "server", "application"]));
    expect(tags).toEqual(new Set(["application", "project", "server"]));
  });

  it("lets DOKPLOY_ENABLED_TAGS override presets", async () => {
    process.env.DOKPLOY_TOOL_PRESET = "core";
    process.env.DOKPLOY_ENABLED_TAGS = "project,application";

    const tools = await getApiToolList();
    const tags = new Set(tools.map((tool) => tool.name.split("-")[0]));

    expect(tools).toHaveLength(countByTags(["project", "application"]));
    expect(tags).toEqual(new Set(["application", "project"]));
  });

  it("excludes DOKPLOY_DISABLED_TAGS after selecting tools", async () => {
    process.env.DOKPLOY_TOOL_PRESET = "deploy";
    process.env.DOKPLOY_DISABLED_TAGS = "domain,deployment";

    const tools = await getApiToolList();
    const tags = new Set(tools.map((tool) => tool.name.split("-")[0]));

    expect(tools).toHaveLength(
      countByTags(["project", "environment", "server", "application", "compose"]),
    );
    expect(tags.has("domain")).toBe(false);
    expect(tags.has("deployment")).toBe(false);
  });

  it("falls back to all tools for an unknown preset", async () => {
    process.env.DOKPLOY_TOOL_PRESET = "unknown";

    const tools = await getToolList();

    expect(tools).toHaveLength(allTools.length);
  });

  it("exposes only read-only tools when DOKPLOY_READ_ONLY=true", async () => {
    process.env.DOKPLOY_READ_ONLY = "true";

    const tools = await getToolList();
    const readOnlyTools = allTools.filter(isReadOnly);

    expect(tools).toHaveLength(readOnlyTools.length);
    expect(tools.length).toBeLessThan(allTools.length);
    for (const tool of tools) {
      expect(tool.annotations?.readOnlyHint, `Tool "${tool.name}" is not read-only`).toBe(true);
    }
    const names = tools.map((tool) => tool.name);
    expect(names).not.toContain("application-delete");
    expect(names).not.toContain("deployment-deployAndWait");
    expect(names).not.toContain(LOAD_TOOLS);
    expect(names).toContain("application-one");
    expect(names).toContain("deployment-latest");
  });

  it("rejects calls to write tools in read-only mode", async () => {
    process.env.DOKPLOY_READ_ONLY = "true";

    const client = await connect();
    const result = await client
      .callTool({ name: "application-delete", arguments: { applicationId: "app-1" } })
      .catch((error: unknown) => ({ isError: true, content: String(error) }));
    await client.close();

    expect(result.isError).toBe(true);
    expect(JSON.stringify(result.content)).toMatch(/not found/i);
  });

  it("combines DOKPLOY_READ_ONLY with presets and tag filters", async () => {
    process.env.DOKPLOY_READ_ONLY = "true";
    process.env.DOKPLOY_TOOL_PRESET = "minimal";

    const tools = await getApiToolList();

    expect(tools).toHaveLength(countByTags(["project", "application"], { readOnly: true }));
  });

  it.each([
    "false",
    "0",
    "no",
    "off",
    "",
  ])("keeps write tools when DOKPLOY_READ_ONLY=%j", async (value) => {
    process.env.DOKPLOY_READ_ONLY = value;

    const tools = await getToolList();

    expect(tools).toHaveLength(allTools.length);
  });

  it("fails closed on an unrecognized DOKPLOY_READ_ONLY value", async () => {
    process.env.DOKPLOY_READ_ONLY = "enabled";

    const tools = await getToolList();

    expect(tools).toHaveLength(allTools.filter(isReadOnly).length);
  });

  it("lists workflow tools alongside generated tools without name collisions", async () => {
    const tools = await getToolList();
    const names = tools.map((tool) => tool.name);

    expect(names).toContain("deployment-deployAndWait");
    expect(names).toContain("deployment-latest");
    expect(new Set(names).size).toBe(names.length);
  });

  it("filters workflow tools by tag like generated tools", async () => {
    process.env.DOKPLOY_ENABLED_TAGS = "project";

    const names = (await getToolList()).map((tool) => tool.name);

    expect(names).not.toContain("deployment-deployAndWait");
    expect(names).not.toContain("deployment-latest");
  });

  it("runs a workflow tool end to end through the MCP server", async () => {
    // The handler reads the client config for redaction settings.
    process.env.DOKPLOY_URL = "https://dokploy.example.com";
    process.env.DOKPLOY_API_KEY = "test-key";
    vi.mocked(apiClient.get).mockImplementation(async (path: string) =>
      path === "/deployment.readLogs"
        ? { data: "log tail" }
        : { data: [{ deploymentId: "dep-1", status: "error", errorMessage: "build failed" }] },
    );

    const client = await connect();
    const result = await client.callTool({
      name: "deployment-latest",
      arguments: { applicationId: "app-1" },
    });
    await client.close();

    const payload = parseResult(result);
    expect(result.isError).toBeFalsy();
    expect(payload.data).toMatchObject({
      status: "error",
      deployment: { deploymentId: "dep-1", errorMessage: "build failed" },
      logs: "log tail",
    });
    expect(apiClient.get).toHaveBeenCalledWith("/deployment.readLogs", {
      params: { deploymentId: "dep-1", tail: 50 },
    });
  });

  it("does not list dokploy-loadTools when every tool is already loaded", async () => {
    const names = (await getToolList()).map((tool) => tool.name);

    expect(names).not.toContain(LOAD_TOOLS);
  });

  it("lists dokploy-loadTools when a preset leaves tools unloaded", async () => {
    process.env.DOKPLOY_TOOL_PRESET = "minimal";

    const loader = (await getToolList()).find((tool) => tool.name === LOAD_TOOLS);

    expect(loader).toBeDefined();
    expect(loader?.description).toContain("postgres");
    expect(loader?.description).not.toMatch(/\bapplication\b,/);
  });

  it("can be turned off with DOKPLOY_DYNAMIC_TOOLS=false", async () => {
    process.env.DOKPLOY_TOOL_PRESET = "minimal";
    process.env.DOKPLOY_DYNAMIC_TOOLS = "false";

    const tools = await getToolList();

    expect(tools.map((tool) => tool.name)).not.toContain(LOAD_TOOLS);
    expect(tools).toHaveLength(countByTags(["project", "application"]));
  });

  it("loads a tool group on demand (including workflow tools) and notifies the client once", async () => {
    process.env.DOKPLOY_TOOL_PRESET = "minimal";
    const client = await connect();
    const listChanged = vi.fn();
    client.setNotificationHandler(ToolListChangedNotificationSchema, listChanged);

    const before = (await client.listTools()).tools.map((tool) => tool.name);
    const result = await client.callTool({
      name: LOAD_TOOLS,
      arguments: { tags: ["Postgres", "deployment"] },
    });
    const after = (await client.listTools()).tools;
    await client.close();

    const payload = parseResult(result).data;
    const afterNames = after.map((tool) => tool.name);
    expect(before).not.toContain("postgres-one");
    expect(afterNames).toContain("postgres-one");
    expect(afterNames).toContain("deployment-all");
    expect(afterNames).toContain("deployment-deployAndWait");
    expect(afterNames).toContain("deployment-latest");
    expect(after).toHaveLength(before.length + countByTags(["postgres", "deployment"]));
    expect(payload.loaded.map((group: { tag: string }) => group.tag)).toEqual([
      "postgres",
      "deployment",
    ]);
    expect(payload.loaded[0].tools).toHaveLength(countByTags(["postgres"]));
    expect(payload.loaded[1].tools).toHaveLength(countByTags(["deployment"]));
    expect(payload.available.map((group: { tag: string }) => group.tag)).not.toContain("postgres");
    expect(listChanged).toHaveBeenCalledTimes(1);

    const loaded = after.find((tool) => tool.name === "postgres-one");
    expect((loaded?.inputSchema as Record<string, unknown>).$schema).toBe(
      "https://json-schema.org/draft/2020-12/schema",
    );
  });

  it("keeps on-demand loading strictly read-only when DOKPLOY_READ_ONLY=true", async () => {
    process.env.DOKPLOY_TOOL_PRESET = "minimal";
    process.env.DOKPLOY_READ_ONLY = "true";
    const client = await connect();

    const result = await client.callTool({
      name: LOAD_TOOLS,
      arguments: { tags: ["deployment", "admin"] },
    });
    const after = (await client.listTools()).tools;
    await client.close();

    const payload = parseResult(result).data;
    const afterNames = after.map((tool) => tool.name);

    expect(afterNames).toContain("deployment-all");
    expect(afterNames).toContain("deployment-latest");
    expect(afterNames).not.toContain("deployment-deployAndWait");
    expect(afterNames).not.toContain("deployment-killProcess");
    expect(afterNames).not.toContain("admin-setupMonitoring");
    for (const tool of after) {
      expect(tool.annotations?.readOnlyHint, `Tool "${tool.name}" is not read-only`).toBe(true);
    }
    expect(payload.loaded).toHaveLength(1);
    expect(payload.loaded[0].tools).toHaveLength(countByTags(["deployment"], { readOnly: true }));
    expect(payload.unavailable).toEqual([
      { tag: "admin", reason: "no read-only tools in this tag (DOKPLOY_READ_ONLY is enabled)" },
    ]);
  });

  it("lists loadable groups when called without tags", async () => {
    process.env.DOKPLOY_TOOL_PRESET = "minimal";
    const client = await connect();

    const payload = parseResult(await client.callTool({ name: LOAD_TOOLS, arguments: {} })).data;
    await client.close();

    expect(payload.loaded).toEqual([]);
    expect(payload.available).toContainEqual({ tag: "postgres", tools: countByTags(["postgres"]) });
    expect(payload.available.map((group: { tag: string }) => group.tag)).not.toContain("project");
  });

  it("never loads DOKPLOY_DISABLED_TAGS and reports why a tag is unavailable", async () => {
    process.env.DOKPLOY_TOOL_PRESET = "minimal";
    process.env.DOKPLOY_DISABLED_TAGS = "settings";
    const client = await connect();

    const result = await client.callTool({
      name: LOAD_TOOLS,
      arguments: { tags: ["settings", "project", "nope"] },
    });
    const names = (await client.listTools()).tools.map((tool) => tool.name);
    await client.close();

    const payload = parseResult(result).data;
    expect(payload.loaded).toEqual([]);
    expect(payload.unavailable).toEqual([
      { tag: "settings", reason: "disabled by DOKPLOY_DISABLED_TAGS" },
      { tag: "project", reason: "already loaded" },
      { tag: "nope", reason: "unknown tag" },
    ]);
    expect(names.some((name) => name.startsWith("settings-"))).toBe(false);
  });

  it("reports a group as already loaded on a second request", async () => {
    process.env.DOKPLOY_TOOL_PRESET = "minimal";
    const client = await connect();

    await client.callTool({ name: LOAD_TOOLS, arguments: { tags: ["backup"] } });
    const second = await client.callTool({ name: LOAD_TOOLS, arguments: { tags: ["backup"] } });
    const tools = (await client.listTools()).tools;
    await client.close();

    expect(parseResult(second).data.unavailable).toEqual([
      { tag: "backup", reason: "already loaded" },
    ]);
    expect(new Set(tools.map((tool) => tool.name)).size).toBe(tools.length);
  });

  it("every tool inputSchema has $schema set to draft 2020-12", async () => {
    const tools = await getToolList();
    for (const tool of tools) {
      const schema = tool.inputSchema as Record<string, unknown>;
      expect(schema.$schema, `Tool "${tool.name}" is missing $schema or has wrong draft`).toBe(
        "https://json-schema.org/draft/2020-12/schema",
      );
    }
  });

  it("no tool inputSchema contains any $schema key at nested levels", async () => {
    const tools = await getToolList();

    function findNestedSchemaKeys(obj: unknown, path = ""): string[] {
      if (obj === null || typeof obj !== "object") return [];
      if (Array.isArray(obj)) {
        return obj.flatMap((item, i) => findNestedSchemaKeys(item, `${path}[${i}]`));
      }
      const record = obj as Record<string, unknown>;
      const found: string[] = [];
      for (const [key, value] of Object.entries(record)) {
        const currentPath = path ? `${path}.${key}` : key;
        if (key === "$schema" && path !== "") found.push(currentPath);
        found.push(...findNestedSchemaKeys(value, currentPath));
      }
      return found;
    }

    for (const tool of tools) {
      const found = findNestedSchemaKeys(tool.inputSchema);
      expect(
        found,
        `Tool "${tool.name}" has nested $schema keys at: ${found.join(", ")}`,
      ).toHaveLength(0);
    }
  });

  it("no tool inputSchema exposes regex lookaround patterns", async () => {
    const tools = await getToolList();

    function findLookaroundPatterns(obj: unknown, path = ""): string[] {
      if (obj === null || typeof obj !== "object") return [];
      if (Array.isArray(obj)) {
        return obj.flatMap((item, i) => findLookaroundPatterns(item, `${path}[${i}]`));
      }

      const record = obj as Record<string, unknown>;
      const found: string[] = [];
      for (const [key, value] of Object.entries(record)) {
        const currentPath = path ? `${path}.${key}` : key;
        if (key === "pattern" && typeof value === "string" && /\(\?<?[=!]/.test(value)) {
          found.push(currentPath);
        }
        found.push(...findLookaroundPatterns(value, currentPath));
      }
      return found;
    }

    for (const tool of tools) {
      const found = findLookaroundPatterns(tool.inputSchema);
      expect(
        found,
        `Tool "${tool.name}" exposes provider-incompatible lookaround patterns at: ${found.join(", ")}`,
      ).toHaveLength(0);
    }
  });

  it("no tool inputSchema exposes patterns invalid under strict regex syntax", async () => {
    const tools = await getToolList();

    function findStrictInvalidPatterns(obj: unknown, path = ""): string[] {
      if (obj === null || typeof obj !== "object") return [];
      if (Array.isArray(obj)) {
        return obj.flatMap((item, i) => findStrictInvalidPatterns(item, `${path}[${i}]`));
      }

      const record = obj as Record<string, unknown>;
      const found: string[] = [];
      for (const [key, value] of Object.entries(record)) {
        const currentPath = path ? `${path}.${key}` : key;
        if (key === "pattern" && typeof value === "string") {
          try {
            new RegExp(value, "v");
          } catch {
            found.push(`${currentPath}: ${value}`);
          }
        }
        found.push(...findStrictInvalidPatterns(value, currentPath));
      }
      return found;
    }

    for (const tool of tools) {
      const found = findStrictInvalidPatterns(tool.inputSchema);
      expect(
        found,
        `Tool "${tool.name}" exposes provider-incompatible patterns at: ${found.join(", ")}`,
      ).toHaveLength(0);
    }
  });

  it("describes every generated tool in words, not only by its route", async () => {
    const workflowNames = new Set(workflowTools.map((tool) => tool.name));
    const tools = (await getToolList()).filter((tool) => !workflowNames.has(tool.name));
    for (const tool of tools) {
      expect(tool.description, `Tool "${tool.name}" has a bare route description`).not.toMatch(
        /^(GET|POST) \//,
      );
      expect(tool.description, `Tool "${tool.name}" description lost its route`).toMatch(
        /\[(GET|POST) \/[\w.]+\]$/,
      );
    }
  });

  it("all tools have name, inputSchema with type=object", async () => {
    const tools = await getToolList();
    for (const tool of tools) {
      expect(tool.name, "tool is missing name").toBeTruthy();
      expect(tool.inputSchema, `tool "${tool.name}" is missing inputSchema`).toBeDefined();
      expect(
        (tool.inputSchema as Record<string, unknown>).type,
        `tool "${tool.name}" inputSchema is missing type`,
      ).toBe("object");
    }
  });

  it("no tool inputSchema uses draft-04 boolean exclusiveMinimum or exclusiveMaximum", async () => {
    const tools = await getToolList();

    function findNonNumericExclusiveBounds(obj: unknown, path = ""): string[] {
      if (obj === null || typeof obj !== "object") return [];
      if (Array.isArray(obj)) {
        return obj.flatMap((item, i) => findNonNumericExclusiveBounds(item, `${path}[${i}]`));
      }

      const record = obj as Record<string, unknown>;
      const found: string[] = [];
      for (const [key, value] of Object.entries(record)) {
        const currentPath = path ? `${path}.${key}` : key;
        if (
          (key === "exclusiveMinimum" || key === "exclusiveMaximum") &&
          typeof value !== "number"
        ) {
          found.push(`${currentPath}=${JSON.stringify(value)}`);
        }
        found.push(...findNonNumericExclusiveBounds(value, currentPath));
      }
      return found;
    }

    for (const tool of tools) {
      const found = findNonNumericExclusiveBounds(tool.inputSchema);
      expect(
        found,
        `Tool "${tool.name}" exposes non-numeric exclusive bounds at: ${found.join(", ")}`,
      ).toHaveLength(0);
    }

    for (const toolName of ["dnsProvider-createRecord", "dnsProvider-updateRecord"]) {
      const tool = tools.find((item) => item.name === toolName);
      expect(tool, `Expected tool "${toolName}" to exist`).toBeDefined();
      const ttl = (tool!.inputSchema as { properties?: Record<string, Record<string, unknown>> })
        .properties?.ttl;
      expect(ttl?.exclusiveMinimum).toBe(0);
      expect(ttl?.minimum).toBeUndefined();
    }
  });

  it("normalizes both exclusiveMinimum and exclusiveMaximum to numeric draft 2020-12 bounds", () => {
    const schema = toDraft2020_12JsonSchema(
      z.object({
        positiveInt: z.number().int().gt(0),
        boundedFloat: z.number().gt(1.5).lt(9.5),
      }),
    ) as {
      properties: Record<string, Record<string, unknown>>;
    };

    expect(schema.properties.positiveInt.exclusiveMinimum).toBe(0);
    expect(schema.properties.positiveInt.minimum).toBeUndefined();
    expect(schema.properties.boundedFloat.exclusiveMinimum).toBe(1.5);
    expect(schema.properties.boundedFloat.minimum).toBeUndefined();
    expect(schema.properties.boundedFloat.exclusiveMaximum).toBe(9.5);
    expect(schema.properties.boundedFloat.maximum).toBeUndefined();
  });
});
