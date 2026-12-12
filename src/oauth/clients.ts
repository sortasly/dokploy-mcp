import {
	InvalidClientError,
	InvalidClientMetadataError,
	OAuthError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { z } from "zod";
import {
	approvedRedirect,
	type OAuthConfiguration,
	validatedScopes,
} from "./config.ts";
import {
	constantTimeEqual,
	credential,
	digest,
	isCredential,
} from "./credentials.ts";
import type { OAuthClient, OAuthStore } from "./types.ts";

class InvalidRedirectUriError extends OAuthError {
	static override errorCode = "invalid_redirect_uri";
}

export const UNAPPROVED_CLIENT_TTL_MS = 24 * 60 * 60_000;
export const MAX_REGISTERED_CLIENTS = 1_000;

export const clientAuthMethods = [
	"none",
	"client_secret_post",
	"client_secret_basic",
] as const;

export interface ClientAuthentication {
	method: "client_secret_basic";
	clientId: string;
	secret: string;
}

const registrationSchema = z.object({
	redirect_uris: z.array(z.string().max(2_048)).min(1).max(10),
	client_name: z
		.string()
		.trim()
		.min(1)
		.max(120)
		.regex(/^[^\p{Cc}]+$/u)
		.default("MCP client"),
	token_endpoint_auth_method: z
		.enum(clientAuthMethods)
		.default("client_secret_basic"),
	grant_types: z
		.array(z.enum(["authorization_code", "refresh_token"]))
		.min(1)
		.max(2)
		.default(["authorization_code"]),
	response_types: z.array(z.literal("code")).length(1).default(["code"]),
	scope: z.string().max(256).optional(),
});

export async function registerClient(
	value: unknown,
	config: OAuthConfiguration,
	store: OAuthStore,
	now: Date,
) {
	if (!config.dynamicRegistration) {
		throw new InvalidClientMetadataError("Dynamic registration is disabled.");
	}
	const parsed = registrationSchema.safeParse(value);
	if (!parsed.success) {
		throw new InvalidClientMetadataError(
			"Invalid client metadata. Use authorization_code, code responses and a supported authentication method.",
		);
	}
	const metadata = parsed.data;
	if (!metadata.grant_types.includes("authorization_code")) {
		throw new InvalidClientMetadataError(
			"The authorization_code grant is required.",
		);
	}
	if (!metadata.redirect_uris.every(approvedRedirect)) {
		throw new InvalidRedirectUriError(
			"Use exact HTTPS or HTTP loopback callbacks without credentials or fragments.",
		);
	}
	let scopes: string[];
	try {
		scopes = validatedScopes(
			metadata.scope ?? config.approvedScopes.join(" "),
			config.approvedScopes,
		);
	} catch {
		throw new InvalidClientMetadataError("Requested scopes are not approved.");
	}
	const secret =
		metadata.token_endpoint_auth_method === "none"
			? undefined
			: credential("secret");
	const client: OAuthClient = {
		id: credential("client"),
		issuer: config.issuer,
		name: metadata.client_name,
		redirectUris: [...new Set(metadata.redirect_uris)],
		scopes,
		grantTypes: [...new Set(metadata.grant_types)],
		authMethod: metadata.token_endpoint_auth_method,
		secretHash: secret ? digest(secret) : null,
		createdAt: now,
		approvedAt: null,
	};
	if (!(await store.createClient(client))) {
		return null;
	}
	return {
		client_id: client.id,
		client_id_issued_at: Math.floor(now.getTime() / 1_000),
		...(secret ? { client_secret: secret, client_secret_expires_at: 0 } : {}),
		client_name: client.name,
		redirect_uris: client.redirectUris,
		grant_types: client.grantTypes,
		response_types: ["code"],
		token_endpoint_auth_method: client.authMethod,
		scope: client.scopes.join(" "),
	};
}

export async function resolveClient(
	config: OAuthConfiguration,
	store: OAuthStore,
	clientId: string,
	now: Date,
): Promise<OAuthClient> {
	if (config.clientId && config.redirectUri && clientId === config.clientId) {
		return {
			id: config.clientId,
			issuer: config.issuer,
			name: "Preconfigured MCP client",
			redirectUris: [config.redirectUri],
			scopes: [...config.approvedScopes],
			grantTypes: ["authorization_code", "refresh_token"],
			authMethod: "none",
			secretHash: null,
			createdAt: new Date(0),
			approvedAt: new Date(0),
		};
	}
	if (config.dynamicRegistration && isCredential(clientId, "client")) {
		const client = await store.getClient(clientId);
		if (
			client &&
			client.issuer === config.issuer &&
			(client.approvedAt ||
				client.createdAt.getTime() + UNAPPROVED_CLIENT_TTL_MS > now.getTime())
		) {
			return client;
		}
	}
	throw new InvalidClientError(
		"Client is unavailable. Register or configure the client again.",
	);
}

export function authenticateClient(
	client: OAuthClient,
	params: Record<string, string>,
	authentication?: ClientAuthentication,
): void {
	if (
		params.client_assertion !== undefined ||
		params.client_assertion_type !== undefined
	) {
		throw new InvalidClientError("Client assertions are not supported.");
	}
	const method = authentication
		? "client_secret_basic"
		: params.client_secret !== undefined
			? "client_secret_post"
			: "none";
	if (
		method !== client.authMethod ||
		(authentication && params.client_secret !== undefined)
	) {
		throw new InvalidClientError(
			"Use the registered client authentication method.",
		);
	}
	if (method === "none") {
		return;
	}
	const secret = authentication?.secret ?? params.client_secret;
	if (
		!secret ||
		!client.secretHash ||
		!constantTimeEqual(digest(secret), client.secretHash)
	) {
		throw new InvalidClientError("Invalid client credentials.");
	}
}
