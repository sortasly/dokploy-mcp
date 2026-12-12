import { InvalidScopeError } from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { isReadOnlyMode } from "../config.ts";
import { MCP_SCOPES, type McpScope } from "../types.ts";

export { MCP_SCOPES, type McpScope };

export const AUTHORIZATION_TTL_MS = 5 * 60_000;
export const CODE_TTL_MS = 60_000;
export const ACCESS_TTL_MS = 10 * 60_000;
export const GRANT_TTL_MS = 30 * 24 * 60 * 60_000;
export const REFRESH_IDLE_TTL_MS = 7 * 24 * 60 * 60_000;

export const DEFAULT_OAUTH_DB_PATH = "./data/oauth.sqlite";

const DISCORD_SNOWFLAKE_RE = /^\d{17,20}$/;
const FALSE_VALUES = new Set(["false", "0", "no", "off"]);

export interface OAuthConfiguration {
	issuer: string;
	resource: string;
	sessionSecret: string;
	discordClientId: string;
	discordClientSecret: string;
	allowedUserIds: readonly string[];
	dbPath: string;
	clientId: string;
	redirectUri: string;
	approvedScopes: readonly McpScope[];
	production: boolean;
	dynamicRegistration: boolean;
}

export interface HttpAuthConfig {
	publicOrigin: string | null;
	publicUrlInvalid: boolean;
	bearerToken?: string;
	bearerScopes: readonly McpScope[];
	production: boolean;
	oauth: OAuthConfiguration | null;
}

export function validatedScopes(
	value: string | undefined,
	approved: readonly string[],
): McpScope[] {
	const scopes = [
		...new Set((value ?? "dokploy.read").split(/\s+/).filter(Boolean)),
	];
	if (
		!scopes.includes("dokploy.read") ||
		(scopes.includes("dokploy.destructive") &&
			!scopes.includes("dokploy.write")) ||
		scopes.some((scope) => !approved.includes(scope))
	) {
		throw new InvalidScopeError("Requested scopes are not approved.");
	}
	return scopes as McpScope[];
}

export function publicMcpOrigin(
	value: string | undefined,
	production: boolean,
): string | null {
	try {
		const url = new URL(value ?? "");
		if (
			url.username ||
			url.password ||
			url.search ||
			url.hash ||
			url.pathname !== "/"
		) {
			return null;
		}
		if (
			url.protocol !== "https:" &&
			(production ||
				url.protocol !== "http:" ||
				!["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))
		) {
			return null;
		}
		return url.origin;
	} catch {
		return null;
	}
}

export function approvedRedirect(value: string): boolean {
	try {
		const url = new URL(value);
		return (
			value.length <= 2_048 &&
			!value.includes("*") &&
			!/[\s\\\p{Cc}]/u.test(value) &&
			!url.username &&
			!url.password &&
			!url.hash &&
			url.href === value &&
			(url.protocol === "https:" ||
				(url.protocol === "http:" &&
					["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))) &&
			!["code", "state", "iss", "error", "error_description"].some((key) =>
				url.searchParams.has(key),
			)
		);
	} catch {
		return false;
	}
}

export function parseAllowedUserIds(
	raw: string | undefined,
): readonly string[] | null {
	if (!raw?.trim()) {
		return null;
	}
	const parts = raw
		.split(",")
		.map((entry) => entry.trim())
		.filter((entry) => entry.length > 0);
	if (parts.length === 0) {
		return null;
	}
	for (const id of parts) {
		if (!DISCORD_SNOWFLAKE_RE.test(id)) {
			return null;
		}
	}
	return [...new Set(parts)];
}

function parseApprovedScopes(
	raw: string | undefined,
	readOnly: boolean,
): readonly McpScope[] | null {
	if (readOnly) {
		return ["dokploy.read"];
	}
	const source = raw?.trim()
		? raw.split(/[\s,]+/).filter(Boolean)
		: [...MCP_SCOPES];
	const unique = [...new Set(source)];
	if (
		!unique.includes("dokploy.read") ||
		unique.some((scope) => !MCP_SCOPES.includes(scope as McpScope)) ||
		(unique.includes("dokploy.destructive") &&
			!unique.includes("dokploy.write"))
	) {
		return null;
	}
	return unique as McpScope[];
}

function parseDynamicRegistration(raw: string | undefined): boolean {
	if (raw === undefined || raw.trim() === "") {
		return true;
	}
	return !FALSE_VALUES.has(raw.trim().toLowerCase());
}

export function loadHttpAuthConfig(
	env: Record<string, string | undefined> = Bun.env,
): HttpAuthConfig {
	const production = env.NODE_ENV === "production";
	const readOnly = isReadOnlyMode(env);

	const rawPublicUrl = env.MCP_PUBLIC_URL?.trim();
	const publicOrigin = rawPublicUrl
		? publicMcpOrigin(rawPublicUrl, production)
		: null;
	const publicUrlInvalid = Boolean(rawPublicUrl) && publicOrigin === null;

	const rawBearer = env.MCP_BEARER_TOKEN;
	const bearerToken =
		rawBearer && rawBearer.trim().length > 0 && !/\s/.test(rawBearer)
			? rawBearer
			: undefined;
	const bearerScopes: readonly McpScope[] = readOnly
		? ["dokploy.read"]
		: [...MCP_SCOPES];

	const sessionSecret = env.SESSION_SECRET?.trim() ?? "";
	const discordClientId = env.DISCORD_CLIENT_ID?.trim() ?? "";
	const discordClientSecret = env.DISCORD_CLIENT_SECRET?.trim() ?? "";
	const allowedUserIds = parseAllowedUserIds(env.DISCORD_ALLOWED_USER_IDS);
	const dbPath = env.OAUTH_DB_PATH?.trim() || DEFAULT_OAUTH_DB_PATH;
	const dynamicRegistration = parseDynamicRegistration(
		env.OAUTH_DYNAMIC_REGISTRATION,
	);
	const clientId = env.OAUTH_CLIENT_ID?.trim() ?? "";
	const redirectUri = env.OAUTH_REDIRECT_URI?.trim() ?? "";
	const predefined = Boolean(clientId || redirectUri);
	const approvedScopes = parseApprovedScopes(
		env.OAUTH_APPROVED_SCOPES,
		readOnly,
	);

	const oauthValid =
		Boolean(publicOrigin) &&
		Boolean(sessionSecret) &&
		Boolean(discordClientId) &&
		Boolean(discordClientSecret) &&
		allowedUserIds !== null &&
		approvedScopes !== null &&
		(predefined || dynamicRegistration) &&
		(!predefined ||
			(/^[A-Za-z0-9._~-]{1,256}$/.test(clientId) &&
				!clientId.startsWith("dokploy2_client_") &&
				approvedRedirect(redirectUri)));

	const oauth: OAuthConfiguration | null =
		oauthValid && publicOrigin && allowedUserIds && approvedScopes
			? {
					issuer: publicOrigin,
					resource: `${publicOrigin}/mcp`,
					sessionSecret,
					discordClientId,
					discordClientSecret,
					allowedUserIds,
					dbPath,
					clientId,
					redirectUri,
					approvedScopes,
					production,
					dynamicRegistration,
				}
			: null;

	return {
		publicOrigin,
		publicUrlInvalid,
		...(bearerToken ? { bearerToken } : {}),
		bearerScopes,
		production,
		oauth,
	};
}
