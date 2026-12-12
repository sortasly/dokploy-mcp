import { describe, expect, it } from "bun:test";
import { z } from "zod";
import { deriveAnnotations } from "../scripts/derive-annotations.ts";
import {
	describeOperation,
	resourceLabel,
} from "../scripts/describe-operation.ts";
import {
	isDisjointDiscriminatedOneOf,
	isSafeRegexPattern,
	type JsonSchema,
	jsonSchemaToZod,
} from "../scripts/json-schema-to-zod.ts";
import { generatedTools } from "../src/generated/tools.ts";

const ROOT_DIR = `${import.meta.dir}/..`;

function evalZod(schema: JsonSchema): z.ZodType {
	const code = jsonSchemaToZod(schema);
	return new Function("z", `return (${code});`)(z) as z.ZodType;
}

describe("jsonSchemaToZod", () => {
	it("emits primitive types including z.int() and type arrays", () => {
		expect(jsonSchemaToZod({ type: "string" })).toBe("z.string()");
		expect(jsonSchemaToZod({ type: "number" })).toBe("z.number()");
		expect(jsonSchemaToZod({ type: "integer" })).toBe("z.int()");
		expect(jsonSchemaToZod({ type: "boolean" })).toBe("z.boolean()");
		expect(jsonSchemaToZod({ type: "null" })).toBe("z.null()");
		expect(jsonSchemaToZod({ type: ["string", "null"] })).toBe(
			"z.union([z.string(), z.null()])",
		);

		const nullableInt = evalZod({ type: ["integer", "null"], minimum: 1 });
		expect(nullableInt.safeParse(5).success).toBe(true);
		expect(nullableInt.safeParse(null).success).toBe(true);
		expect(nullableInt.safeParse(1.5).success).toBe(false);
		expect(nullableInt.safeParse(0).success).toBe(false);
	});

	it("handles const, enum, anyOf, and disjoint oneOf", () => {
		expect(jsonSchemaToZod({ type: "string", const: "cloudflare" })).toBe(
			'z.literal("cloudflare")',
		);
		expect(jsonSchemaToZod({ type: "string", enum: ["a", "b"] })).toBe(
			'z.enum(["a", "b"])',
		);
		expect(jsonSchemaToZod({ enum: [1, "two", true] })).toBe(
			'z.union([z.literal(1), z.literal("two"), z.literal(true)])',
		);

		const oneOfSchema: JsonSchema = {
			type: "object",
			oneOf: [
				{
					type: "object",
					properties: {
						providerType: { type: "string", const: "cloudflare" },
						apiToken: { type: "string", minLength: 1 },
					},
					required: ["providerType", "apiToken"],
				},
				{
					type: "object",
					properties: {
						providerType: { type: "string", const: "route53" },
						accessKeyId: { type: "string", minLength: 1 },
					},
					required: ["providerType", "accessKeyId"],
				},
			],
		};

		expect(isDisjointDiscriminatedOneOf(oneOfSchema.oneOf!)).toBe(true);
		const zodExpr = jsonSchemaToZod(oneOfSchema);
		expect(zodExpr.startsWith("z.union([")).toBe(true);
		const compiled = evalZod(oneOfSchema);
		expect(
			compiled.safeParse({ providerType: "cloudflare", apiToken: "tok" })
				.success,
		).toBe(true);
		expect(
			compiled.safeParse({ providerType: "route53", apiToken: "tok" }).success,
		).toBe(false);
	});

	it("handles object properties, required, additionalProperties, and propertyNames", () => {
		expect(
			jsonSchemaToZod({
				type: "object",
				properties: { id: { type: "string" }, label: { type: "string" } },
				required: ["id"],
				additionalProperties: true,
			}),
		).toBe(
			'z.looseObject({ "id": z.string(), "label": z.string().optional() })',
		);

		expect(
			jsonSchemaToZod({
				type: "object",
				properties: { id: { type: "string" } },
				required: ["id"],
				additionalProperties: false,
			}),
		).toBe('z.strictObject({ "id": z.string() })');

		expect(
			jsonSchemaToZod({
				type: "object",
				properties: { id: { type: "string" } },
				required: ["id"],
				additionalProperties: { type: "number" },
			}),
		).toBe('z.object({ "id": z.string() }).catchall(z.number())');

		const recordExpr = jsonSchemaToZod({
			type: "object",
			propertyNames: { type: "string", pattern: "^[A-Za-z_][A-Za-z0-9_]*$" },
			additionalProperties: { type: "string" },
		});
		expect(recordExpr).toBe(
			'z.record(z.string().regex(new RegExp("^[A-Za-z_][A-Za-z0-9_]*$")), z.string())',
		);
		const compiledRecord = evalZod({
			type: "object",
			propertyNames: { type: "string", pattern: "^[A-Za-z_][A-Za-z0-9_]*$" },
			additionalProperties: { type: "string" },
		});
		expect(compiledRecord.safeParse({ GOOD_KEY: "val" }).success).toBe(true);
		expect(compiledRecord.safeParse({ "bad-key": "val" }).success).toBe(false);
	});

	it("handles arrays, string formats, numeric bounds, defaults, and descriptions", () => {
		expect(
			jsonSchemaToZod({
				type: "array",
				items: { type: "string" },
				minItems: 1,
				maxItems: 5,
			}),
		).toBe("z.array(z.string()).min(1).max(5)");

		expect(jsonSchemaToZod({ type: "string", format: "email" })).toBe(
			"z.email()",
		);
		expect(jsonSchemaToZod({ type: "string", format: "uri" })).toBe("z.url()");
		expect(jsonSchemaToZod({ type: "string", format: "ipv4" })).toBe(
			"z.ipv4()",
		);
		expect(jsonSchemaToZod({ type: "string", format: "ipv6" })).toBe(
			"z.ipv6()",
		);
		expect(jsonSchemaToZod({ type: "string", format: "cidrv4" })).toBe(
			"z.cidrv4()",
		);
		expect(jsonSchemaToZod({ type: "string", format: "cidrv6" })).toBe(
			"z.cidrv6()",
		);
		expect(jsonSchemaToZod({ type: "string", format: "binary" })).toBe(
			"z.string()",
		);

		expect(
			jsonSchemaToZod({
				type: "integer",
				exclusiveMinimum: 0,
				maximum: 100,
				default: 10,
				description: "Page limit",
			}),
		).toBe('z.int().gt(0).lte(100).default(10).describe("Page limit")');

		expect(
			jsonSchemaToZod({
				type: "number",
				minimum: 0,
				exclusiveMaximum: 1,
			}),
		).toBe("z.number().gte(0).lt(1)");
	});

	it("validates regex patterns with v flag and rejects lookarounds", () => {
		expect(isSafeRegexPattern("^[a-z0-9]+$")).toBe(true);
		expect(isSafeRegexPattern("^(?!\\.)[a-z]+$")).toBe(false);
		expect(isSafeRegexPattern("^(?=.*[a-z]).+$")).toBe(false);
		expect(isSafeRegexPattern("(?<=foo)bar")).toBe(false);
		expect(isSafeRegexPattern("(?<!foo)bar")).toBe(false);
		expect(isSafeRegexPattern("^[a-zA-Z0-9._-]+$")).toBe(false);

		expect(
			jsonSchemaToZod({
				type: "string",
				minLength: 1,
				maxLength: 10,
				pattern: "^(?!\\.)[a-z]+$",
			}),
		).toBe("z.string().min(1).max(10)");

		expect(
			jsonSchemaToZod({
				type: "string",
				pattern: "^[a-z0-9]+$",
			}),
		).toBe('z.string().regex(new RegExp("^[a-z0-9]+$"))');
	});
});

describe("deriveAnnotations", () => {
	it("marks GET operations read-only and idempotent", () => {
		expect(deriveAnnotations("get", "application-one")).toEqual({
			readOnlyHint: true,
			idempotentHint: true,
			openWorldHint: true,
		});
	});

	it.each([
		"application-delete",
		"mounts-remove",
		"settings-cleanAll",
		"settings-cleanUnusedVolumes",
		"docker-killContainer",
		"dockerDiskUsage-pruneBuildCache",
		"application-clearDeployments",
		"whitelabeling-reset",
		"user-revokeSession",
		"sandbox-kill",
		"patch-cleanPatchRepos",
		"cloudServer-delete",
	])("marks %s destructive and not idempotent", (operationId) => {
		expect(deriveAnnotations("post", operationId)).toEqual({
			destructiveHint: true,
			openWorldHint: true,
		});
	});

	it("matches destructive verbs as whole words only", () => {
		expect(
			deriveAnnotations("post", "settings-updateDockerCleanup").destructiveHint,
		).toBeUndefined();
		expect(
			deriveAnnotations("post", "settings-updateLogCleanup").destructiveHint,
		).toBeUndefined();
	});

	it("does not treat dropDeployment (zip upload) as destructive", () => {
		expect(
			deriveAnnotations("post", "application-dropDeployment").destructiveHint,
		).toBeUndefined();
	});

	it("never marks a GET operation destructive", () => {
		expect(
			deriveAnnotations("get", "settings-getLogCleanupStatus").destructiveHint,
		).toBeUndefined();
	});

	it.each([
		"application-update",
		"application-saveEnvironment",
		"organization-setDefault",
		"postgres-changeStatus",
		"cloudServer-updateFirewall",
		"sandbox-setTimeout",
	])("marks %s idempotent", (operationId) => {
		expect(deriveAnnotations("post", operationId).idempotentHint).toBe(true);
	});

	it.each([
		"application-create",
		"application-deploy",
		"application-redeploy",
		"application-start",
		"application-stop",
		"settings-toggleDashboard",
		"user-generateToken",
		"schedule-runManually",
		"environment-duplicate",
		"settings-setupGPU",
		"cloudServer-purchase",
		"rollback-rollback",
	])("does not claim %s is idempotent", (operationId) => {
		expect(
			deriveAnnotations("post", operationId).idempotentHint,
		).toBeUndefined();
	});
});

describe("describeOperation", () => {
	it("uses the shared template for common actions", () => {
		expect(
			describeOperation({
				operationId: "application-one",
				method: "get",
				path: "/application.one",
				requiredParams: ["applicationId"],
			}),
		).toBe(
			"Get an application by ID. Requires: applicationId. [GET /application.one]",
		);
	});

	it("pluralizes list actions", () => {
		expect(
			describeOperation({
				operationId: "registry-all",
				method: "get",
				path: "/registry.all",
			}),
		).toBe("List Docker registries. [GET /registry.all]");
	});

	it("uses a readable resource name for database tags", () => {
		expect(
			describeOperation({
				operationId: "postgres-stop",
				method: "post",
				path: "/postgres.stop",
				requiredParams: ["postgresId"],
			}),
		).toBe(
			"Stop a PostgreSQL database. Requires: postgresId. [POST /postgres.stop]",
		);
	});

	it("picks the article by sound for spelled-out acronyms", () => {
		expect(
			describeOperation({
				operationId: "sshKey-create",
				method: "post",
				path: "/sshKey.create",
			}),
		).toBe("Create an SSH key. [POST /sshKey.create]");
		expect(
			describeOperation({
				operationId: "sso-one",
				method: "get",
				path: "/sso.one",
			}),
		).toBe("Get an SSO provider by ID. [GET /sso.one]");
	});

	it('uses "a" before a consonant sound spelled with a vowel', () => {
		expect(
			describeOperation({
				operationId: "user-one",
				method: "get",
				path: "/user.one",
			}),
		).toBe("Get a user by ID. [GET /user.one]");
	});

	it("treats list like all", () => {
		expect(
			describeOperation({
				operationId: "schedule-list",
				method: "get",
				path: "/schedule.list",
			}),
		).toBe("List scheduled jobs. [GET /schedule.list]");
		expect(
			describeOperation({
				operationId: "sandbox-list",
				method: "get",
				path: "/sandbox.list",
			}),
		).toBe("List sandboxes. [GET /sandbox.list]");
	});

	it("humanises actions without a template and keeps the resource as context", () => {
		expect(
			describeOperation({
				operationId: "application-saveGithubProvider",
				method: "post",
				path: "/application.saveGithubProvider",
			}),
		).toBe(
			"Save GitHub provider (application). [POST /application.saveGithubProvider]",
		);
		expect(
			describeOperation({
				operationId: "cloudServer-vmInfo",
				method: "get",
				path: "/cloudServer.vmInfo",
			}),
		).toBe("VM info (cloud server). [GET /cloudServer.vmInfo]");
	});

	it("warns that saveEnvironment replaces the whole block", () => {
		expect(
			describeOperation({
				operationId: "application-saveEnvironment",
				method: "post",
				path: "/application.saveEnvironment",
			}),
		).toContain("Overwrites the whole block");
	});

	it("prefers an explicit override over the template", () => {
		expect(
			describeOperation({
				operationId: "application-deploy",
				method: "post",
				path: "/application.deploy",
			}),
		).toContain("Returns before the build finishes");
	});

	it("falls back to the route when the operationId has no tag", () => {
		expect(
			describeOperation({
				operationId: "health",
				method: "get",
				path: "/health",
			}),
		).toBe("GET /health");
	});
});

describe("resourceLabel", () => {
	it("humanises tags without an explicit label", () => {
		expect(resourceLabel("dockerDiskUsage")).toBe("Docker disk usage");
		expect(resourceLabel("telemetryProvider")).toBe("telemetry provider");
	});
});

describe("generatedTools and codegen verification", () => {
	it("passes scripts/generate-tools.ts --check", () => {
		const result = Bun.spawnSync(
			["bun", "scripts/generate-tools.ts", "--check"],
			{
				cwd: ROOT_DIR,
				stdout: "pipe",
				stderr: "pipe",
			},
		);
		const stdout = new TextDecoder().decode(result.stdout);
		const stderr = new TextDecoder().decode(result.stderr);
		expect(result.exitCode, `stderr: ${stderr}`).toBe(0);
		expect(stdout).toContain("Generated files are up to date");
	});

	it("validates metadata, safeParse, and z.toJSONSchema for every generated tool", async () => {
		const spec = (await Bun.file(
			`${ROOT_DIR}/src/generated/openapi.json`,
		).json()) as {
			paths: Record<string, Record<string, { operationId?: string }>>;
		};
		let expectedCount = 0;
		for (const methods of Object.values(spec.paths)) {
			for (const op of Object.values(methods)) {
				if (op.operationId) expectedCount++;
			}
		}

		expect(generatedTools.length).toBe(expectedCount);
		const seenNames = new Set<string>();

		for (const tool of generatedTools) {
			expect(tool.name.length).toBeGreaterThan(0);
			expect(seenNames.has(tool.name)).toBe(false);
			seenNames.add(tool.name);

			expect(tool.tag.length).toBeGreaterThan(0);
			expect(["GET", "POST"]).toContain(tool.method);
			expect(tool.path.startsWith("/")).toBe(true);
			expect(tool.description.length).toBeGreaterThan(0);
			expect(tool.description).not.toContain("\u2014");

			const parsed = tool.schema.safeParse({});
			expect(typeof parsed.success).toBe("boolean");

			const jsonSchema = z.toJSONSchema(tool.schema, {
				target: "draft-2020-12",
				io: "input",
				unrepresentable: "any",
			});
			expect(jsonSchema).toBeTypeOf("object");
		}
	});
});
