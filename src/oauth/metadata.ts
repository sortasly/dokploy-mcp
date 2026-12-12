import {
	OAuthMetadataSchema,
	OAuthProtectedResourceMetadataSchema,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import { clientAuthMethods } from "./clients.ts";
import type { OAuthConfiguration } from "./config.ts";

export function protectedResourceMetadata(config: OAuthConfiguration) {
	return OAuthProtectedResourceMetadataSchema.parse({
		resource: config.resource,
		authorization_servers: [config.issuer],
		scopes_supported: [...config.approvedScopes],
		bearer_methods_supported: ["header"],
		resource_name: "Dokploy MCP",
	});
}

export function authorizationServerMetadata(config: OAuthConfiguration) {
	return OAuthMetadataSchema.parse({
		issuer: config.issuer,
		authorization_endpoint: `${config.issuer}/auth/mcp/login`,
		token_endpoint: `${config.issuer}/auth/mcp/token`,
		revocation_endpoint: `${config.issuer}/auth/mcp/revoke`,
		...(config.dynamicRegistration
			? { registration_endpoint: `${config.issuer}/auth/mcp/register` }
			: {}),
		response_types_supported: ["code"],
		response_modes_supported: ["query"],
		grant_types_supported: ["authorization_code", "refresh_token"],
		token_endpoint_auth_methods_supported: config.dynamicRegistration
			? [...clientAuthMethods]
			: ["none"],
		revocation_endpoint_auth_methods_supported: config.dynamicRegistration
			? [...clientAuthMethods]
			: ["none"],
		code_challenge_methods_supported: ["S256"],
		scopes_supported: [...config.approvedScopes],
		client_id_metadata_document_supported: false,
		authorization_response_iss_parameter_supported: true,
	});
}
