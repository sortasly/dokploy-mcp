import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

export function formatToolSuccess(
	message: string,
	data?: unknown,
): CallToolResult {
	const payload: Record<string, unknown> = {
		success: true,
		message,
		...(data !== undefined && data !== null ? { data } : {}),
	};

	return {
		structuredContent: payload,
		content: [
			{
				type: "text",
				text: JSON.stringify(payload, null, 2),
			},
		],
	};
}

export function formatToolError(
	message: string,
	details?: string,
): CallToolResult {
	const payload: Record<string, unknown> = {
		success: false,
		error: message,
		...(details ? { details } : {}),
	};

	return {
		isError: true,
		structuredContent: payload,
		content: [
			{
				type: "text",
				text: JSON.stringify(payload, null, 2),
			},
		],
	};
}
