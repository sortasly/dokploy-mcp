import type { z } from "zod";

export const MCP_SCOPES = [
	"dokploy.read",
	"dokploy.write",
	"dokploy.destructive",
] as const;

export type McpScope = (typeof MCP_SCOPES)[number];

export type McpPrincipal =
	| { mode: "stdio"; userId: "stdio"; scopes: readonly McpScope[] }
	| { mode: "bearer"; userId: "bearer"; scopes: readonly McpScope[] }
	| {
			mode: "oauth";
			userId: string;
			scopes: readonly McpScope[];
			grantId: string;
	  };

export interface ToolAnnotations {
	title?: string;
	readOnlyHint?: boolean;
	destructiveHint?: boolean;
	idempotentHint?: boolean;
	openWorldHint?: boolean;
}

export interface ToolDefinition {
	name: string;
	description: string;
	tag: string;
	method: "GET" | "POST";
	path: string;
	schema: z.ZodType;
	binaryFields?: string[];
	annotations?: ToolAnnotations;
}

export interface DokployRequestOptions {
	params?: Record<string, unknown>;
	headers?: Record<string, string>;
	idempotent?: boolean;
	signal?: AbortSignal;
}

export interface DokployHttpClient {
	get<T = unknown>(
		path: string,
		options?: DokployRequestOptions,
	): Promise<{ status: number; data: T }>;
	post<T = unknown>(
		path: string,
		body?: unknown,
		options?: DokployRequestOptions,
	): Promise<{ status: number; data: T }>;
}

export interface WorkflowResult {
	message: string;
	data?: unknown;
}

export interface WorkflowToolDefinition {
	name: string;
	description: string;
	tag: string;
	readOnly: boolean;
	schema: z.ZodType;
	annotations?: ToolAnnotations;
	run: (
		input: Record<string, unknown>,
		api: DokployHttpClient,
	) => Promise<WorkflowResult>;
}

export type AnyTool = ToolDefinition | WorkflowToolDefinition;
