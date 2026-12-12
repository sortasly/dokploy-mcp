import type {
	AnyTool,
	McpPrincipal,
	McpScope,
	WorkflowToolDefinition,
} from "../types.ts";

const READ_SCOPES: readonly McpScope[] = Object.freeze(["dokploy.read"]);
const WRITE_SCOPES: readonly McpScope[] = Object.freeze([
	"dokploy.read",
	"dokploy.write",
]);
const DESTRUCTIVE_SCOPES: readonly McpScope[] = Object.freeze([
	"dokploy.read",
	"dokploy.write",
	"dokploy.destructive",
]);

export function isWorkflowTool(tool: AnyTool): tool is WorkflowToolDefinition {
	return "run" in tool;
}

export function isReadOnlyTool(tool: AnyTool): boolean {
	return isWorkflowTool(tool) ? tool.readOnly : tool.method === "GET";
}

export function requiredToolScopes(tool: AnyTool): readonly McpScope[] {
	if (isReadOnlyTool(tool)) {
		return READ_SCOPES;
	}
	if (tool.annotations?.destructiveHint) {
		return DESTRUCTIVE_SCOPES;
	}
	return WRITE_SCOPES;
}

export function permitsScopes(
	principal: McpPrincipal,
	requiredScopes: readonly McpScope[],
): boolean {
	return requiredScopes.every((scope) => principal.scopes.includes(scope));
}

export function permitsTool(principal: McpPrincipal, tool: AnyTool): boolean {
	return permitsScopes(principal, requiredToolScopes(tool));
}
