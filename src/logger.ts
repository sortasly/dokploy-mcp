export interface Logger {
	debug(message: string, meta?: Record<string, unknown>): void;
	info(message: string, meta?: Record<string, unknown>): void;
	warn(message: string, meta?: Record<string, unknown>): void;
	error(message: string, meta?: Record<string, unknown>): void;
}

type LogLevelName = "debug" | "info" | "warn" | "error";

const LOG_LEVEL_PRIORITY: Record<
	LogLevelName | "silent" | "none" | "off",
	number
> = {
	debug: 0,
	info: 1,
	warn: 2,
	error: 3,
	silent: 4,
	none: 4,
	off: 4,
};

function currentMinLevel(): number {
	const raw = Bun.env.LOG_LEVEL?.trim().toLowerCase();
	if (!raw) return LOG_LEVEL_PRIORITY.info;
	if (Object.hasOwn(LOG_LEVEL_PRIORITY, raw)) {
		return LOG_LEVEL_PRIORITY[raw as keyof typeof LOG_LEVEL_PRIORITY];
	}
	return LOG_LEVEL_PRIORITY.info;
}

function safeSerialize(entry: Record<string, unknown>): string {
	try {
		return JSON.stringify(entry);
	} catch {
		return JSON.stringify({
			level: entry.level,
			message: entry.message,
			timestamp: entry.timestamp,
			context: {
				service: (entry.context as Record<string, unknown> | undefined)
					?.service,
			},
		});
	}
}

export function createLogger(scope: string): Logger {
	function emit(
		level: LogLevelName,
		message: string,
		meta?: Record<string, unknown>,
	): void {
		if (LOG_LEVEL_PRIORITY[level] < currentMinLevel()) return;
		const entry = {
			level,
			message,
			timestamp: new Date().toISOString(),
			context: { service: scope, ...meta },
		};
		// Always write to stderr so stdout stays strictly reserved for stdio JSON-RPC.
		console.error(safeSerialize(entry));
	}

	return {
		debug: (message, meta) => emit("debug", message, meta),
		info: (message, meta) => emit("info", message, meta),
		warn: (message, meta) => emit("warn", message, meta),
		error: (message, meta) => emit("error", message, meta),
	};
}
