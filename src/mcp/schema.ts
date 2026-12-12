import { z } from "zod";

const JSON_SCHEMA_2020_12 = "https://json-schema.org/draft/2020-12/schema";
const schemaCache = new WeakMap<z.ZodType, Record<string, unknown>>();

function stripInternalAndNestedSchemaKeys(value: unknown): void {
	if (value === null || typeof value !== "object") return;
	if (Array.isArray(value)) {
		for (const item of value) stripInternalAndNestedSchemaKeys(item);
		return;
	}
	const record = value as Record<string, unknown>;
	for (const key of Object.keys(record)) {
		if (key === "$schema" || key === "~standard") {
			delete record[key];
		} else {
			stripInternalAndNestedSchemaKeys(record[key]);
		}
	}
}

// Provider schema validators accept only a conservative subset of ECMA-262:
// lookarounds and loosely-escaped character classes are rejected even though JS allows them.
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

function normaliseExclusiveBounds(value: unknown): void {
	if (value === null || typeof value !== "object") return;
	if (Array.isArray(value)) {
		for (const item of value) normaliseExclusiveBounds(item);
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
		normaliseExclusiveBounds(child);
	}
}

// Memoised per Zod schema instance so repeated tools/list calls do not re-convert schemas.
export function toDraft2020_12JsonSchema(
	schema: z.ZodType,
): Record<string, unknown> {
	const cached = schemaCache.get(schema);
	if (cached) return cached;

	const raw = z.toJSONSchema(schema, {
		target: "draft-2020-12",
		io: "input",
		unrepresentable: "any",
	}) as Record<string, unknown>;

	// Shallow copy drops Zod's non-enumerable, non-configurable "~standard" property.
	const result: Record<string, unknown> = { ...raw };
	stripInternalAndNestedSchemaKeys(result);
	stripUnsupportedRegexPatterns(result);
	normaliseExclusiveBounds(result);

	if (result.type === undefined) {
		// Root z.union schemas omit top-level "type"; MCP ToolSchema requires type: "object".
		result.type = "object";
	}
	result.$schema = JSON_SCHEMA_2020_12;

	schemaCache.set(schema, result);
	return result;
}
