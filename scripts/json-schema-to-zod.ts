export interface JsonSchemaObject {
	type?: string | string[];
	const?: unknown;
	enum?: unknown[];
	anyOf?: JsonSchema[];
	oneOf?: JsonSchema[];
	allOf?: JsonSchema[];
	properties?: Record<string, JsonSchema>;
	required?: string[];
	additionalProperties?: JsonSchema;
	propertyNames?: JsonSchema;
	items?: JsonSchema;
	minItems?: number;
	maxItems?: number;
	minLength?: number;
	maxLength?: number;
	pattern?: string;
	format?: string;
	minimum?: number;
	maximum?: number;
	exclusiveMinimum?: number | boolean;
	exclusiveMaximum?: number | boolean;
	default?: unknown;
	description?: string;
}

export type JsonSchema = JsonSchemaObject | boolean;

const LOOKAROUND_PATTERN = /\(\?(?:<=|<!|=|!)/;

const FORMAT_WITH_BUILTIN_REGEX = new Set([
	"email",
	"ipv4",
	"ipv6",
	"cidrv4",
	"cidrv6",
]);

function isSchemaObject(value: unknown): value is JsonSchemaObject {
	return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Check whether a JSON Schema regex pattern is safe to emit into Zod v4
 * without lookarounds or invalid ES2024 unicodeSets (`v` flag) syntax.
 */
export function isSafeRegexPattern(pattern: string): boolean {
	if (LOOKAROUND_PATTERN.test(pattern)) {
		return false;
	}
	try {
		new RegExp(pattern, "v");
		new RegExp(pattern);
		return true;
	} catch {
		return false;
	}
}

function getAllowedDiscriminatorValues(propSchema: unknown): string[] | null {
	if (!isSchemaObject(propSchema)) return null;
	if (
		typeof propSchema.const === "string" ||
		typeof propSchema.const === "number" ||
		typeof propSchema.const === "boolean"
	) {
		return [String(propSchema.const)];
	}
	if (Array.isArray(propSchema.enum) && propSchema.enum.length > 0) {
		return propSchema.enum.map((v) => String(v));
	}
	return null;
}

/**
 * Detect `{ oneOf: [...] }` where every branch is an object sharing a required
 * discriminator property with mutually disjoint literal/enum values.
 */
export function isDisjointDiscriminatedOneOf(branches: unknown[]): boolean {
	if (branches.length < 2) return false;
	const branchObjects: JsonSchemaObject[] = [];
	for (const branch of branches) {
		if (
			!isSchemaObject(branch) ||
			branch.type !== "object" ||
			!isSchemaObject(branch.properties)
		) {
			return false;
		}
		branchObjects.push(branch);
	}

	const firstProps = Object.keys(branchObjects[0]!.properties!);
	for (const candidateKey of firstProps) {
		const seen = new Set<string>();
		let disjoint = true;

		for (const branch of branchObjects) {
			const props = branch.properties!;
			const required = Array.isArray(branch.required) ? branch.required : [];
			if (!required.includes(candidateKey)) {
				disjoint = false;
				break;
			}
			const values = getAllowedDiscriminatorValues(props[candidateKey]);
			if (!values) {
				disjoint = false;
				break;
			}
			for (const val of values) {
				if (seen.has(val)) {
					disjoint = false;
					break;
				}
				seen.add(val);
			}
			if (!disjoint) break;
		}

		if (disjoint) return true;
	}

	return false;
}

function appendCommonModifiers(expr: string, schema: JsonSchemaObject): string {
	let result = expr;
	if (schema.default !== undefined) {
		result += `.default(${JSON.stringify(schema.default)})`;
	}
	if (typeof schema.description === "string" && schema.description.length > 0) {
		result += `.describe(${JSON.stringify(schema.description)})`;
	}
	return result;
}

function emitEnum(values: unknown[]): string {
	if (values.length === 0) return "z.never()";
	if (values.every((v): v is string => typeof v === "string")) {
		return `z.enum([${values.map((v) => JSON.stringify(v)).join(", ")}])`;
	}
	if (values.length === 1) {
		return `z.literal(${JSON.stringify(values[0])})`;
	}
	return `z.union([${values.map((v) => `z.literal(${JSON.stringify(v)})`).join(", ")}])`;
}

function emitUnion(branches: JsonSchema[]): string {
	if (branches.length === 0) return "z.never()";
	if (branches.length === 1) return jsonSchemaToZod(branches[0]!);
	return `z.union([${branches.map((b) => jsonSchemaToZod(b)).join(", ")}])`;
}

function emitString(schema: JsonSchemaObject): string {
	let expr: string;
	switch (schema.format) {
		case "email":
			expr = "z.email()";
			break;
		case "uri":
			expr = "z.url()";
			break;
		case "ipv4":
			expr = "z.ipv4()";
			break;
		case "ipv6":
			expr = "z.ipv6()";
			break;
		case "cidrv4":
			expr = "z.cidrv4()";
			break;
		case "cidrv6":
			expr = "z.cidrv6()";
			break;
		case "binary":
		default:
			expr = "z.string()";
			break;
	}

	if (typeof schema.minLength === "number") {
		expr += `.min(${schema.minLength})`;
	}
	if (typeof schema.maxLength === "number") {
		expr += `.max(${schema.maxLength})`;
	}
	if (
		typeof schema.pattern === "string" &&
		!(
			typeof schema.format === "string" &&
			FORMAT_WITH_BUILTIN_REGEX.has(schema.format)
		) &&
		isSafeRegexPattern(schema.pattern)
	) {
		expr += `.regex(new RegExp(${JSON.stringify(schema.pattern)}))`;
	}

	return expr;
}

function emitNumber(schema: JsonSchemaObject, isInteger: boolean): string {
	let expr = isInteger ? "z.int()" : "z.number()";

	if (typeof schema.exclusiveMinimum === "number") {
		expr += `.gt(${schema.exclusiveMinimum})`;
	} else if (
		schema.exclusiveMinimum === true &&
		typeof schema.minimum === "number"
	) {
		expr += `.gt(${schema.minimum})`;
	} else if (typeof schema.minimum === "number") {
		expr += `.gte(${schema.minimum})`;
	}

	if (typeof schema.exclusiveMaximum === "number") {
		expr += `.lt(${schema.exclusiveMaximum})`;
	} else if (
		schema.exclusiveMaximum === true &&
		typeof schema.maximum === "number"
	) {
		expr += `.lt(${schema.maximum})`;
	} else if (typeof schema.maximum === "number") {
		expr += `.lte(${schema.maximum})`;
	}

	return expr;
}

function emitArray(schema: JsonSchemaObject): string {
	const itemExpr =
		schema.items !== undefined ? jsonSchemaToZod(schema.items) : "z.unknown()";
	let expr = `z.array(${itemExpr})`;

	if (typeof schema.minItems === "number") {
		expr += `.min(${schema.minItems})`;
	}
	if (typeof schema.maxItems === "number") {
		expr += `.max(${schema.maxItems})`;
	}

	return expr;
}

function emitObject(schema: JsonSchemaObject): string {
	const hasProps = isSchemaObject(schema.properties);
	const propEntries = hasProps ? Object.entries(schema.properties!) : [];
	const hasRecordHints =
		schema.propertyNames !== undefined ||
		(schema.additionalProperties !== undefined &&
			typeof schema.additionalProperties !== "boolean");

	if (!hasProps || (propEntries.length === 0 && hasRecordHints)) {
		if (schema.additionalProperties === false) {
			return "z.strictObject({})";
		}
		if (
			schema.propertyNames !== undefined ||
			typeof schema.additionalProperties === "object"
		) {
			const keyExpr =
				schema.propertyNames !== undefined
					? jsonSchemaToZod(schema.propertyNames)
					: "z.string()";
			const valueExpr =
				schema.additionalProperties === undefined ||
				schema.additionalProperties === true
					? "z.unknown()"
					: jsonSchemaToZod(schema.additionalProperties);
			return `z.record(${keyExpr}, ${valueExpr})`;
		}
		return "z.looseObject({})";
	}

	const requiredSet = new Set(
		Array.isArray(schema.required) ? schema.required : [],
	);
	const fields = propEntries.map(([key, propSchema]) => {
		const propExpr = jsonSchemaToZod(propSchema);
		const hasDefault =
			isSchemaObject(propSchema) && propSchema.default !== undefined;
		const isOptional = !requiredSet.has(key) && !hasDefault;
		return `${JSON.stringify(key)}: ${propExpr}${isOptional ? ".optional()" : ""}`;
	});
	const body = fields.length > 0 ? `{ ${fields.join(", ")} }` : "{}";

	if (schema.additionalProperties === true) {
		return `z.looseObject(${body})`;
	}
	if (schema.additionalProperties === false) {
		return `z.strictObject(${body})`;
	}
	if (isSchemaObject(schema.additionalProperties)) {
		return `z.object(${body}).catchall(${jsonSchemaToZod(schema.additionalProperties)})`;
	}
	return `z.object(${body})`;
}

function inferSchemaType(schema: JsonSchemaObject): string | undefined {
	if (
		schema.properties !== undefined ||
		schema.additionalProperties !== undefined ||
		schema.propertyNames !== undefined
	) {
		return "object";
	}
	if (schema.items !== undefined) {
		return "array";
	}
	if (
		schema.minLength !== undefined ||
		schema.maxLength !== undefined ||
		schema.pattern !== undefined ||
		schema.format !== undefined
	) {
		return "string";
	}
	if (
		schema.minimum !== undefined ||
		schema.maximum !== undefined ||
		schema.exclusiveMinimum !== undefined ||
		schema.exclusiveMaximum !== undefined
	) {
		return "number";
	}
	return undefined;
}

/**
 * Emit a Zod v4 source-code expression for a JSON Schema definition.
 */
export function jsonSchemaToZod(schema: JsonSchema): string {
	if (schema === true) return "z.unknown()";
	if (schema === false) return "z.never()";

	let expr: string;

	if (schema.const !== undefined) {
		expr = `z.literal(${JSON.stringify(schema.const)})`;
	} else if (Array.isArray(schema.enum)) {
		expr = emitEnum(schema.enum);
	} else if (Array.isArray(schema.oneOf)) {
		// Disjoint discriminated oneOf and general oneOf both compile to serialisable unions.
		isDisjointDiscriminatedOneOf(schema.oneOf);
		expr = emitUnion(schema.oneOf);
	} else if (Array.isArray(schema.anyOf)) {
		expr = emitUnion(schema.anyOf);
	} else if (Array.isArray(schema.allOf)) {
		if (schema.allOf.length === 0) {
			expr = "z.unknown()";
		} else {
			const branches = schema.allOf.map((branch) => jsonSchemaToZod(branch));
			expr = branches.reduce((acc, branch) => `${acc}.and(${branch})`);
		}
	} else if (Array.isArray(schema.type)) {
		if (schema.type.length === 0) {
			expr = "z.never()";
		} else if (schema.type.length === 1) {
			return jsonSchemaToZod({ ...schema, type: schema.type[0] });
		} else {
			const branches = schema.type.map((t) =>
				jsonSchemaToZod({
					...schema,
					type: t,
					default: undefined,
					description: undefined,
				}),
			);
			expr = `z.union([${branches.join(", ")}])`;
		}
	} else {
		const resolvedType = schema.type ?? inferSchemaType(schema);
		switch (resolvedType) {
			case "string":
				expr = emitString(schema);
				break;
			case "integer":
				expr = emitNumber(schema, true);
				break;
			case "number":
				expr = emitNumber(schema, false);
				break;
			case "boolean":
				expr = "z.boolean()";
				break;
			case "null":
				expr = "z.null()";
				break;
			case "array":
				expr = emitArray(schema);
				break;
			case "object":
				expr = emitObject(schema);
				break;
			default:
				expr = "z.unknown()";
				break;
		}
	}

	return appendCommonModifiers(expr, schema);
}
