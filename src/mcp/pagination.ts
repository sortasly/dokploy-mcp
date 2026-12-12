import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";

export const MCP_DISCOVERY_PAGE_BYTES = 2 * 1024 * 1024;

const utf8 = new TextEncoder();
const encodeCursor = (value: string): string =>
	utf8.encode(value).toBase64({ alphabet: "base64url", omitPadding: true });

export interface DiscoveryPage<T> {
	tools: T[];
	nextCursor?: string;
}

export function paginateTools<T>(
	tools: T[],
	cursor: unknown,
	pageBytes: number = MCP_DISCOVERY_PAGE_BYTES,
): DiscoveryPage<T> {
	return createToolPager(tools, pageBytes)(cursor);
}

export function createToolPager<T>(
	tools: T[],
	pageBytes: number = MCP_DISCOVERY_PAGE_BYTES,
): (cursor: unknown) => DiscoveryPage<T> {
	const hasher = new Bun.CryptoHasher("sha256");
	hasher.update("[");
	const sizes: number[] = [];
	for (let index = 0; index < tools.length; index++) {
		const json = JSON.stringify(tools[index]);
		if (index !== 0) hasher.update(",");
		hasher.update(json);
		sizes.push(utf8.encode(json).byteLength + 1);
	}
	return pagerFromItems(
		tools.slice(),
		sizes,
		hasher.update("]").digest("hex"),
		pageBytes,
	);
}

function pagerFromItems<T>(
	descriptors: T[],
	sizes: number[],
	revision: string,
	pageBytes: number,
): (cursor: unknown) => DiscoveryPage<T> {
	const pageCache = new Map<number, DiscoveryPage<T>>();
	const reserveBytes = Math.min(1024, Math.floor(pageBytes / 4));

	return (cursor: unknown): DiscoveryPage<T> => {
		let start = 0;
		if (cursor !== undefined) {
			try {
				if (typeof cursor !== "string" || cursor.length > 256)
					throw new Error("bad cursor");
				const decoded = new TextDecoder("utf-8", { fatal: true }).decode(
					Uint8Array.fromBase64(cursor, { alphabet: "base64url" }),
				);
				const value: unknown = JSON.parse(decoded);
				if (
					!Array.isArray(value) ||
					value.length !== 2 ||
					value[0] !== revision ||
					typeof value[1] !== "number" ||
					!Number.isSafeInteger(value[1]) ||
					value[1] <= 0 ||
					value[1] >= descriptors.length ||
					encodeCursor(decoded) !== cursor
				) {
					throw new Error("invalid cursor payload");
				}
				start = value[1];
			} catch {
				throw new McpError(
					ErrorCode.InvalidParams,
					"Invalid discovery cursor. Restart tool discovery.",
				);
			}
		}

		let cached = pageCache.get(start);
		if (!cached) {
			let bytes = reserveBytes;
			let end = start;
			while (end < descriptors.length) {
				const size = sizes[end]!;
				if (bytes + size > pageBytes) {
					if (end === start) {
						throw new Error("An MCP tool exceeds the discovery page budget.");
					}
					break;
				}
				bytes += size;
				end++;
			}
			cached = {
				tools: descriptors.slice(start, end),
				...(end < descriptors.length
					? {
							nextCursor: encodeCursor(JSON.stringify([revision, end])),
						}
					: {}),
			};
			pageCache.set(start, cached);
		}

		return {
			tools: cached.tools.slice(),
			...(cached.nextCursor ? { nextCursor: cached.nextCursor } : {}),
		};
	};
}
