import type { HttpAuthConfig } from "../oauth/config.ts";
import { isCredential, matchesBearer } from "../oauth/credentials.ts";
import type { McpPrincipal, McpScope } from "../types.ts";

export type VerifyOAuthToken = (token: string) => Promise<McpPrincipal | null>;

export function mcpChallenge(
	config: HttpAuthConfig,
	error?: "invalid_token" | "insufficient_scope",
	scopes?: readonly McpScope[],
): string {
	const parts = ['Bearer realm="dokploy-mcp"'];
	if (config.oauth) {
		parts.push(
			`resource_metadata=${JSON.stringify(`${config.oauth.issuer}/.well-known/oauth-protected-resource/mcp`)}`,
		);
	}
	if (error) {
		parts.push(`error=${JSON.stringify(error)}`);
		parts.push(
			`error_description=${JSON.stringify(
				error === "insufficient_scope"
					? "Approve the required scopes to use this tool."
					: "Sign in again to restore Dokploy MCP access.",
			)}`,
		);
	}
	if (scopes?.length) {
		parts.push(`scope=${JSON.stringify(scopes.join(" "))}`);
	}
	return parts.join(", ");
}

export function privateMcpResponse(response: Response): Response {
	const contentType = response.headers.get("content-type") ?? "";
	if (!contentType.includes("text/event-stream")) {
		response.headers.set("Cache-Control", "private, no-store");
	}
	response.headers.set("X-Robots-Tag", "noindex, nofollow, noarchive");
	response.headers.set("Vary", "Authorization, Origin");
	return response;
}

export async function authenticateMcp(
	request: Request,
	config: HttpAuthConfig,
	verifyOAuth?: VerifyOAuthToken,
): Promise<Response | McpPrincipal> {
	// Always fail closed if neither static bearer auth nor Discord OAuth is configured,
	// or if MCP_PUBLIC_URL was supplied with an invalid origin.
	if ((!config.bearerToken && !config.oauth) || config.publicUrlInvalid) {
		return Response.json({ error: "MCP is disabled" }, { status: 404 });
	}

	if (request.headers.has("origin")) {
		const origin = request.headers.get("origin");
		if (!config.publicOrigin || origin !== config.publicOrigin) {
			return Response.json({ error: "Invalid origin" }, { status: 403 });
		}
	}

	const supplied = request.headers.get("authorization") ?? "";

	if (config.bearerToken && matchesBearer(supplied, config.bearerToken)) {
		return {
			mode: "bearer",
			userId: "bearer",
			scopes: config.bearerScopes,
		};
	}

	const tokenValue = supplied.startsWith("Bearer ") ? supplied.slice(7) : "";
	if (config.oauth && verifyOAuth && isCredential(tokenValue, "access")) {
		try {
			const principal = await verifyOAuth(tokenValue);
			if (principal?.mode === "oauth") {
				return principal;
			}
		} catch {
			return Response.json(
				{ error: "MCP authentication unavailable" },
				{ status: 503 },
			);
		}
	}

	return Response.json(
		{ error: "Unauthorized" },
		{
			status: 401,
			headers: {
				"WWW-Authenticate": mcpChallenge(
					config,
					config.oauth && supplied ? "invalid_token" : undefined,
					config.oauth ? config.oauth.approvedScopes : undefined,
				),
			},
		},
	);
}
