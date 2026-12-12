#!/usr/bin/env bun

import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createHttpApp } from "./http/app.ts";
import { createLogger } from "./logger.ts";
import { createMcpServer } from "./mcp/server.ts";

const logger = createLogger("MCP-Entry");

function parsePort(raw: string | undefined): number {
	const value = raw?.trim() || "3000";
	const parsed = Number.parseInt(value, 10);
	if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65_535) {
		throw new Error(`Invalid PORT value: ${value}`);
	}
	return parsed;
}

async function runHttp(): Promise<void> {
	const host = Bun.env.HOST?.trim() || "0.0.0.0";
	const port = parsePort(Bun.env.PORT);
	const runtime = createHttpApp();
	await runtime.init();

	const server = Bun.serve({
		hostname: host,
		port,
		idleTimeout: 120,
		fetch: (request) => runtime.app.handle(request),
	});

	logger.info("Dokploy MCP Streamable HTTP server listening", {
		host: server.hostname,
		port: server.port,
		oauthEnabled: Boolean(runtime.config.oauth),
		bearerEnabled: Boolean(runtime.config.bearerToken),
	});

	let shuttingDown = false;
	const shutdown = async (signal: string) => {
		if (shuttingDown) {
			return;
		}
		shuttingDown = true;
		logger.info("Shutting down Dokploy MCP HTTP server", { signal });
		try {
			await server.stop(true);
			await runtime.close();
		} finally {
			process.exit(0);
		}
	};

	process.on("SIGINT", () => {
		void shutdown("SIGINT");
	});
	process.on("SIGTERM", () => {
		void shutdown("SIGTERM");
	});
}

async function runStdio(): Promise<void> {
	const server = createMcpServer();
	const transport = new StdioServerTransport();
	await server.connect(transport);
	logger.info("Dokploy MCP server running via stdio");
}

async function main(): Promise<void> {
	const args = Bun.argv.slice(2);
	const transportEnv = Bun.env.MCP_TRANSPORT?.trim().toLowerCase();

	if (args.includes("--sse") || transportEnv === "sse") {
		logger.error(
			"Legacy SSE transport (--sse / MCP_TRANSPORT=sse) has been removed. Use Streamable HTTP on /mcp with --http or MCP_TRANSPORT=http.",
		);
		process.exit(1);
	}

	const httpMode = args.includes("--http") || transportEnv === "http";
	if (httpMode) {
		await runHttp();
		return;
	}

	await runStdio();
}

main().catch((error) => {
	logger.error("Fatal error occurred", {
		error: error instanceof Error ? error.message : String(error),
	});
	process.exit(1);
});
