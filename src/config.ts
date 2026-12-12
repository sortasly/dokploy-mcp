import { DEFAULT_REDACTED_FIELDS } from "./client/redact.ts";

export interface DokployConfig {
	dokployUrl: string;
	authToken: string;
	customHeaders: Record<string, string>;
	timeout: number;
	retryAttempts: number;
	retryDelay: number;
	redactEnv: boolean;
	redactFields: string[];
}

export interface RedactionConfig {
	redactEnv: boolean;
	redactFields: string[];
}

const RESERVED_CUSTOM_HEADER_NAMES = new Set([
	"x-api-key",
	"content-type",
	"accept",
]);
const FALSE_BOOLEAN_VALUES = new Set(["false", "0", "no", "off", ""]);
const TRUE_BOOLEAN_VALUES = new Set(["true", "1", "yes", "on"]);

function parseBoolean(value: string | undefined, fallback: boolean): boolean {
	if (value === undefined) return fallback;
	const normalised = value.trim().toLowerCase();
	if (TRUE_BOOLEAN_VALUES.has(normalised)) return true;
	if (FALSE_BOOLEAN_VALUES.has(normalised)) return false;
	return fallback;
}

function parseNonNegativeInt(
	raw: string | undefined,
	fallback: number,
	minValue: number,
): number {
	if (raw === undefined || raw.trim() === "") return fallback;
	const parsed = Number.parseInt(raw.trim(), 10);
	if (!Number.isFinite(parsed) || parsed < minValue) return fallback;
	return parsed;
}

export function parseCustomHeaders(
	rawHeaders: string | undefined,
): Record<string, string> {
	if (rawHeaders === undefined) {
		return {};
	}

	let parsed: unknown;
	try {
		parsed = JSON.parse(rawHeaders);
	} catch (error) {
		throw new Error(
			"Environment variable DOKPLOY_CUSTOM_HEADERS must be valid JSON containing an object of string header names to string values",
			{ cause: error },
		);
	}

	if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
		throw new Error(
			"Environment variable DOKPLOY_CUSTOM_HEADERS must be a JSON object of string header names to string values",
		);
	}

	const customHeaders: Record<string, string> = {};
	for (const [name, value] of Object.entries(parsed)) {
		if (name.trim() === "") {
			throw new Error(
				"Environment variable DOKPLOY_CUSTOM_HEADERS contains an empty header name",
			);
		}

		if (RESERVED_CUSTOM_HEADER_NAMES.has(name.toLowerCase())) {
			throw new Error(
				"Environment variable DOKPLOY_CUSTOM_HEADERS cannot override reserved headers x-api-key, content-type, or accept; configure Dokploy authentication with DOKPLOY_API_KEY",
			);
		}

		if (typeof value !== "string") {
			throw new Error(
				"Environment variable DOKPLOY_CUSTOM_HEADERS must contain only string header values",
			);
		}

		customHeaders[name] = value;
	}

	return customHeaders;
}

export function loadRedactionConfig(
	env: Record<string, string | undefined> = Bun.env,
): RedactionConfig {
	const redactEnv = parseBoolean(env.DOKPLOY_REDACT_ENV, true);
	const parsedFields =
		env.DOKPLOY_REDACT_FIELDS?.split(",")
			.map((field) => field.trim())
			.filter((field) => field.length > 0) ?? [];
	const redactFields =
		parsedFields.length > 0 ? parsedFields : [...DEFAULT_REDACTED_FIELDS];
	return { redactEnv, redactFields };
}

export function loadDokployConfig(
	env: Record<string, string | undefined> = Bun.env,
): DokployConfig {
	const dokployUrl = env.DOKPLOY_URL?.trim();
	const authToken = env.DOKPLOY_API_KEY;

	if (!dokployUrl) {
		throw new Error("Environment variable DOKPLOY_URL is not defined");
	}
	let parsedUrl: URL;
	try {
		parsedUrl = new URL(dokployUrl);
	} catch (error) {
		throw new Error("Environment variable DOKPLOY_URL must be a valid URL", {
			cause: error,
		});
	}
	if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
		throw new Error("Environment variable DOKPLOY_URL must use http or https");
	}

	if (!authToken) {
		throw new Error("Environment variable DOKPLOY_API_KEY is not defined");
	}

	const { redactEnv, redactFields } = loadRedactionConfig(env);

	return {
		dokployUrl,
		authToken,
		customHeaders: parseCustomHeaders(env.DOKPLOY_CUSTOM_HEADERS),
		timeout: parseNonNegativeInt(env.DOKPLOY_TIMEOUT, 30_000, 1),
		retryAttempts: parseNonNegativeInt(env.DOKPLOY_RETRY_ATTEMPTS, 3, 0),
		retryDelay: parseNonNegativeInt(env.DOKPLOY_RETRY_DELAY, 1_000, 0),
		redactEnv,
		redactFields,
	};
}

// Fail closed: any defined value other than an explicit falsy token turns read-only mode on.
export function isReadOnlyMode(
	env: Record<string, string | undefined> = Bun.env,
): boolean {
	const value = env.DOKPLOY_READ_ONLY?.trim().toLowerCase();
	return value !== undefined && !FALSE_BOOLEAN_VALUES.has(value);
}

export function isDynamicLoadingEnabled(
	env: Record<string, string | undefined> = Bun.env,
): boolean {
	const value = env.DOKPLOY_DYNAMIC_TOOLS?.trim().toLowerCase();
	return !["false", "0", "no", "off"].includes(value ?? "");
}
