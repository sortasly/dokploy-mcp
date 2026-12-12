import { deriveAnnotations } from "./derive-annotations.ts";
import { describeOperation } from "./describe-operation.ts";
import {
	type JsonSchema,
	type JsonSchemaObject,
	jsonSchemaToZod,
} from "./json-schema-to-zod.ts";

interface OpenAPISpec {
	paths: Record<string, Record<string, OperationObject>>;
}

interface OperationObject {
	operationId: string;
	tags?: string[];
	summary?: string | null;
	description?: string | null;
	parameters?: ParameterObject[];
	requestBody?: {
		content: {
			"application/json"?: {
				schema: JsonSchema;
			};
			"multipart/form-data"?: {
				schema: JsonSchema;
			};
		};
	};
}

interface ParameterObject {
	name: string;
	in: string;
	schema: JsonSchema;
	required?: boolean;
	description?: string;
}

const SPEC_PATH = `${import.meta.dir}/../src/generated/openapi.json`;
const OUTPUT_PATH = `${import.meta.dir}/../src/generated/tools.ts`;
const TOOLS_MD_PATH = `${import.meta.dir}/../TOOLS.md`;
const CHECK = Bun.argv.includes("--check");
const GENERATED_DATE_LINE = /^\/\/ Generated from openapi\.json on .*$/m;

function formatWithBunFmt(targetPath: string, content: string): string {
	const result = Bun.spawnSync(["bun", "fmt", "--stdin-filepath", targetPath], {
		stdin: new TextEncoder().encode(content),
		stdout: "pipe",
		stderr: "pipe",
	});
	if (result.exitCode !== 0) {
		const stderr = new TextDecoder().decode(result.stderr);
		throw new Error(`bun fmt failed for ${targetPath}: ${stderr}`);
	}
	return new TextDecoder().decode(result.stdout);
}

async function isUpToDate(path: string, expected: string): Promise<boolean> {
	const file = Bun.file(path);
	if (!(await file.exists())) return false;
	const strip = (content: string) => content.replace(GENERATED_DATE_LINE, "");
	return strip(await file.text()) === strip(expected);
}

function formatTitle(operationId: string): string {
	return operationId
		.split("-")
		.map((word) => word.charAt(0).toUpperCase() + word.slice(1))
		.join(" ");
}

function getRequestBodyContent(
	op: OperationObject,
	method: string,
): {
	schema?: JsonSchema;
	binaryFields?: string[];
} {
	if (method.toLowerCase() !== "post") return {};
	const jsonSchema = op.requestBody?.content?.["application/json"]?.schema;
	if (jsonSchema !== undefined) {
		return { schema: jsonSchema };
	}
	const multipartSchema =
		op.requestBody?.content?.["multipart/form-data"]?.schema;
	if (multipartSchema !== undefined) {
		const binaryFields: string[] = [];
		if (
			typeof multipartSchema === "object" &&
			multipartSchema !== null &&
			"properties" in multipartSchema &&
			multipartSchema.properties &&
			typeof multipartSchema.properties === "object"
		) {
			for (const [propName, propVal] of Object.entries(
				multipartSchema.properties,
			)) {
				if (
					propVal !== null &&
					typeof propVal === "object" &&
					(propVal as JsonSchemaObject).format === "binary"
				) {
					binaryFields.push(propName);
				}
			}
		}
		return { schema: multipartSchema, binaryFields };
	}
	return {};
}

function getZodSchema(
	op: OperationObject,
	method: string,
): {
	zodSchema: string;
	binaryFields?: string[];
} {
	const body = getRequestBodyContent(op, method);
	if (body.schema !== undefined) {
		return {
			zodSchema: jsonSchemaToZod(body.schema),
			...(body.binaryFields && body.binaryFields.length > 0
				? { binaryFields: body.binaryFields }
				: {}),
		};
	}

	if (op.parameters && op.parameters.length > 0) {
		const properties: Record<string, JsonSchema> = {};
		const required: string[] = [];

		for (const param of op.parameters) {
			const paramSchema: JsonSchema =
				typeof param.schema === "object" && param.schema !== null
					? {
							...param.schema,
							...(param.description ? { description: param.description } : {}),
						}
					: param.schema;
			properties[param.name] = paramSchema;
			if (param.required) {
				required.push(param.name);
			}
		}

		return {
			zodSchema: jsonSchemaToZod({
				type: "object",
				properties,
				...(required.length > 0 ? { required } : {}),
			}),
		};
	}

	return { zodSchema: "z.object({})" };
}

interface ToolMdEntry {
	operationId: string;
	method: string;
	tag: string;
	description: string;
	params: { name: string; type: string; required: boolean }[];
}

function schemaTypeToString(schema: JsonSchema): string {
	if (typeof schema === "boolean") {
		return schema ? "unknown" : "never";
	}
	if (schema.const !== undefined) {
		return JSON.stringify(schema.const);
	}
	if (schema.enum) {
		return schema.enum.map((v) => JSON.stringify(v)).join(" | ");
	}
	if (schema.anyOf) {
		return [...new Set(schema.anyOf.map((s) => schemaTypeToString(s)))].join(
			" | ",
		);
	}
	if (schema.oneOf) {
		return [...new Set(schema.oneOf.map((s) => schemaTypeToString(s)))].join(
			" | ",
		);
	}
	if (Array.isArray(schema.type)) {
		return schema.type.join(" | ");
	}
	if (schema.type === "array" && schema.items !== undefined) {
		return `${schemaTypeToString(schema.items)}[]`;
	}
	if (schema.type === "string" && schema.format === "binary") {
		return "string (base64)";
	}
	return schema.type || "unknown";
}

function extractParams(
	op: OperationObject,
	method: string,
): ToolMdEntry["params"] {
	const params: ToolMdEntry["params"] = [];

	const body = getRequestBodyContent(op, method);
	if (body.schema !== undefined) {
		const schema = body.schema;
		if (
			typeof schema === "object" &&
			schema !== null &&
			"properties" in schema &&
			schema.properties
		) {
			const requiredSet = new Set(schema.required || []);
			for (const [name, propSchema] of Object.entries(schema.properties)) {
				params.push({
					name,
					type: schemaTypeToString(propSchema),
					required: requiredSet.has(name),
				});
			}
		}
	}

	if (op.parameters) {
		for (const param of op.parameters) {
			const pSchema: JsonSchema =
				typeof param.schema === "object" && param.schema !== null
					? param.schema
					: {};
			params.push({
				name: param.name,
				type: schemaTypeToString(pSchema),
				required: param.required ?? false,
			});
		}
	}

	return params;
}

function escapeTableCell(text: string): string {
	return text.replace(/\|/g, "\\|");
}

function generateToolsMd(entries: ToolMdEntry[]): string {
	const grouped = new Map<string, ToolMdEntry[]>();
	for (const entry of entries) {
		const list = grouped.get(entry.tag) || [];
		list.push(entry);
		grouped.set(entry.tag, list);
	}

	const lines: string[] = [
		"# Dokploy MCP Server - Tools Documentation",
		"",
		"> Auto-generated from the [Dokploy OpenAPI spec](https://docs.dokploy.com/openapi.json). Run `bun run generate` to update.",
		"",
		`- **Total Tools**: ${entries.length}`,
		`- **Categories**: ${grouped.size}`,
		"",
		"## Categories",
		"",
	];

	const sortedTags = [...grouped.entries()].sort((a, b) =>
		a[0].localeCompare(b[0]),
	);
	for (const [tag, tools] of sortedTags) {
		lines.push(`- [${tag}](#${tag}) (${tools.length} tools)`);
	}
	lines.push("");

	for (const [tag, tools] of sortedTags) {
		lines.push(`## ${tag}`, "");
		lines.push("| Tool | Method | Parameters |");
		lines.push("| --- | --- | --- |");

		for (const tool of tools) {
			const requiredParams = tool.params.filter((p) => p.required);
			const optionalParams = tool.params.filter((p) => !p.required);

			const parts: string[] = [];
			if (requiredParams.length > 0) {
				parts.push(
					requiredParams
						.map((p) => `\`${p.name}\` (${escapeTableCell(p.type)})`)
						.join(", "),
				);
			}
			if (optionalParams.length > 0) {
				const optCount = optionalParams.length;
				if (optCount <= 3) {
					parts.push(optionalParams.map((p) => `\`${p.name}\`?`).join(", "));
				} else {
					parts.push(`+${optCount} optional`);
				}
			}
			if (parts.length === 0) {
				parts.push("None");
			}

			lines.push(
				`| \`${tool.operationId}\` | ${tool.method} | ${parts.join(", ")} |`,
			);
		}
		lines.push("");
	}

	lines.push(
		"## Annotations",
		"",
		"All tools include semantic annotations to help MCP clients understand their behaviour:",
		"",
		"- **readOnlyHint**: GET endpoints that only retrieve data",
		"- **destructiveHint**: Operations that delete data or forcibly end something (delete, remove, clean, clear, prune, kill, reset, wipe, purge, revoke)",
		"- **idempotentHint**: Reads, and writes that set a value (update, save, set, change); repeating them gives the same result",
		"- **openWorldHint**: All tools interact with the external Dokploy API",
		"",
	);

	return lines.join("\n");
}

async function main(): Promise<void> {
	console.log("Reading OpenAPI spec...");
	const spec = (await Bun.file(SPEC_PATH).json()) as OpenAPISpec;
	const paths = Object.entries(spec.paths);
	console.log(`Processing ${paths.length} paths...`);

	const tools: string[] = [];
	const mdEntries: ToolMdEntry[] = [];
	let errorCount = 0;

	for (const [path, methods] of paths) {
		for (const [method, op] of Object.entries(methods)) {
			const operationId = op.operationId;
			if (!operationId) {
				console.warn(
					`Skipping ${method.toUpperCase()} ${path}: no operationId`,
				);
				continue;
			}

			try {
				const { zodSchema, binaryFields } = getZodSchema(op, method);
				const params = extractParams(op, method);
				const description = (
					op.summary ||
					op.description ||
					describeOperation({
						operationId,
						method,
						path,
						requiredParams: params.filter((p) => p.required).map((p) => p.name),
					})
				)
					.replace(/`/g, "'")
					.replace(/\u2014/g, "-");
				const title = formatTitle(operationId);
				const annotations = JSON.stringify(
					deriveAnnotations(method, operationId),
				);
				const tag = op.tags?.[0] || "unknown";
				const binaryFieldsLine = binaryFields
					? `\n    binaryFields: ${JSON.stringify(binaryFields)},`
					: "";

				tools.push(`  {
    name: ${JSON.stringify(operationId)},
    description: ${JSON.stringify(description)},
    tag: ${JSON.stringify(tag)},
    method: ${JSON.stringify(method.toUpperCase() as "GET" | "POST")},
    path: ${JSON.stringify(path)},
    schema: ${zodSchema},${binaryFieldsLine}
    annotations: {
      title: ${JSON.stringify(title)},
      ...${annotations},
    },
  }`);

				mdEntries.push({
					operationId,
					method: method.toUpperCase(),
					tag,
					description,
					params,
				});
			} catch (err) {
				errorCount++;
				console.error(
					`Error processing ${operationId}:`,
					(err as Error).message,
				);
			}
		}
	}

	if (errorCount > 0) {
		throw new Error(`Tool generation failed with ${errorCount} error(s).`);
	}

	const rawOutput = `// AUTO-GENERATED FILE. DO NOT EDIT MANUALLY.
// Generated from openapi.json on ${new Date().toISOString().split("T")[0]}
// Run \`bun run generate\` to regenerate

import { z } from "zod";
import type { ToolDefinition } from "../types.ts";

export const generatedTools: ToolDefinition[] = [
${tools.join(",\n")},
];
`;

	const rawMd = generateToolsMd(mdEntries);
	const output = formatWithBunFmt(OUTPUT_PATH, rawOutput);
	const md = formatWithBunFmt(TOOLS_MD_PATH, rawMd);

	if (CHECK) {
		const files: [string, string][] = [
			[OUTPUT_PATH, output],
			[TOOLS_MD_PATH, md],
		];
		const stale: string[] = [];
		for (const [path, expected] of files) {
			if (!(await isUpToDate(path, expected))) {
				stale.push(path);
			}
		}
		if (stale.length > 0) {
			for (const path of stale) console.error(`Out of date: ${path}`);
			console.error("Run `bun run generate` and commit the result.");
			process.exit(1);
		}
		console.log(`Generated files are up to date (${tools.length} tools)`);
		return;
	}

	await Bun.write(OUTPUT_PATH, output);
	console.log(`Generated ${tools.length} tools -> ${OUTPUT_PATH}`);

	await Bun.write(TOOLS_MD_PATH, md);
	console.log(
		`Generated TOOLS.md with ${mdEntries.length} tools -> ${TOOLS_MD_PATH}`,
	);
}

await main();
