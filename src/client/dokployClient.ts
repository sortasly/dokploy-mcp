import { loadDokployConfig, type DokployConfig } from "../config.ts";
import { createLogger } from "../logger.ts";
import type { DokployHttpClient, DokployRequestOptions } from "../types.ts";
import { redactSecretsInText } from "./redact.ts";

const logger = createLogger("DokployClient");
const RETRYABLE_STATUSES = new Set([429, 502, 503, 504]);

export class DokployApiError extends Error {
	readonly status: number;
	readonly data: unknown;

	constructor(status: number, message: string, data?: unknown) {
		super(message);
		this.name = "DokployApiError";
		this.status = status;
		this.data = data;
	}
}

export function getServerErrorMessage(error: unknown): string | undefined {
	if (!(error instanceof DokployApiError)) {
		return undefined;
	}
	const data = error.data as
		| {
				message?: unknown;
				code?: unknown;
				issues?: Array<{ message?: unknown }>;
		  }
		| undefined;
	if (!data || typeof data !== "object") {
		return undefined;
	}
	const issueMessages = Array.isArray(data.issues)
		? data.issues
				.map((issue) => issue?.message)
				.filter((message): message is string => typeof message === "string")
		: [];
	if (issueMessages.length > 0) {
		return issueMessages.join("; ");
	}
	return typeof data.message === "string" && data.message !== data.code
		? data.message
		: undefined;
}

function buildRequestUrl(
	baseUrl: string,
	path: string,
	params?: Record<string, unknown>,
): string {
	const normalisedPath = path.startsWith("/") ? path : `/${path}`;
	const url = new URL(`${baseUrl}${normalisedPath}`);

	if (params) {
		for (const [key, value] of Object.entries(params)) {
			if (value === undefined || value === null) continue;
			if (Array.isArray(value)) {
				for (const item of value) {
					if (item !== undefined && item !== null) {
						url.searchParams.append(key, String(item));
					}
				}
			} else if (typeof value === "object") {
				url.searchParams.set(key, JSON.stringify(value));
			} else {
				url.searchParams.set(key, String(value));
			}
		}
	}

	return url.toString();
}

async function parseResponseBody(response: Response): Promise<unknown> {
	if (response.status === 204 || response.status === 205) {
		return undefined;
	}
	const text = await response.text();
	if (text === "") {
		return undefined;
	}
	try {
		return JSON.parse(text);
	} catch {
		return text;
	}
}

function extractErrorMessage(
	status: number,
	statusText: string,
	data: unknown,
	secrets: readonly (string | undefined)[],
): string {
	if (data && typeof data === "object") {
		const record = data as { message?: unknown; error?: unknown };
		const candidate =
			typeof record.message === "string"
				? record.message
				: typeof record.error === "string"
					? record.error
					: undefined;
		if (candidate) {
			return redactSecretsInText(candidate, secrets);
		}
	}
	const base = statusText ? `HTTP ${status} ${statusText}` : `HTTP ${status}`;
	return redactSecretsInText(base, secrets);
}

export type FetchLike = (
	input: string | URL | Request,
	init?: RequestInit,
) => Promise<Response>;

export function createDokployClient(
	config: DokployConfig = loadDokployConfig(),
	fetchFn: FetchLike = fetch,
): DokployHttpClient {
	const baseUrl = `${config.dokployUrl.replace(/\/+$/, "")}/api`;
	const secrets = [config.authToken, ...Object.values(config.customHeaders)];

	async function request<T>(
		method: "GET" | "POST",
		path: string,
		body?: unknown,
		options?: DokployRequestOptions,
	): Promise<{ status: number; data: T }> {
		const url = buildRequestUrl(baseUrl, path, options?.params);
		const isFormData =
			typeof FormData !== "undefined" && body instanceof FormData;
		const canRetry = options?.idempotent === true;

		for (let attempt = 0; ; attempt++) {
			const timeoutSignal = AbortSignal.timeout(config.timeout);
			const signal = options?.signal
				? AbortSignal.any([options.signal, timeoutSignal])
				: timeoutSignal;

			const headers = new Headers({
				Accept: "application/json",
				...config.customHeaders,
				...options?.headers,
				"x-api-key": config.authToken,
			});

			let requestBody: BodyInit | undefined;
			if (method === "POST") {
				if (isFormData) {
					// Never set Content-Type manually on FormData so fetch adds the multipart boundary.
					headers.delete("content-type");
					requestBody = body as FormData;
				} else if (body !== undefined) {
					if (!headers.has("content-type")) {
						headers.set("Content-Type", "application/json");
					}
					requestBody = JSON.stringify(body);
				}
			}

			const startedAt = Date.now();
			try {
				logger.debug("Making API request", {
					method,
					path,
					attempt: attempt + 1,
				});

				const response = await fetchFn(url, {
					method,
					headers,
					body: requestBody,
					signal,
				});

				const data = await parseResponseBody(response);

				if (!response.ok) {
					if (
						canRetry &&
						RETRYABLE_STATUSES.has(response.status) &&
						attempt < config.retryAttempts
					) {
						const retryNumber = attempt + 1;
						logger.warn("Retrying Dokploy API request after retryable status", {
							method,
							path,
							status: response.status,
							retry: retryNumber,
						});
						await Bun.sleep(config.retryDelay * retryNumber);
						continue;
					}

					const message = extractErrorMessage(
						response.status,
						response.statusText,
						data,
						secrets,
					);
					logger.error("Dokploy API request failed", {
						method,
						path,
						status: response.status,
						message,
					});
					throw new DokployApiError(response.status, message, data);
				}

				logger.info("API request completed", {
					method,
					path,
					status: response.status,
					durationMs: Date.now() - startedAt,
				});

				return { status: response.status, data: data as T };
			} catch (error) {
				if (error instanceof DokployApiError) {
					throw error;
				}
				if (options?.signal?.aborted) {
					throw error;
				}
				if (canRetry && attempt < config.retryAttempts) {
					const retryNumber = attempt + 1;
					logger.warn("Retrying Dokploy API request after network error", {
						method,
						path,
						retry: retryNumber,
						error: redactSecretsInText(
							error instanceof Error ? error.message : String(error),
							secrets,
						),
					});
					await Bun.sleep(config.retryDelay * retryNumber);
					continue;
				}

				const message = redactSecretsInText(
					error instanceof Error ? error.message : "Network error",
					secrets,
				);
				logger.error("Network error during Dokploy API request", {
					method,
					path,
					error: message,
				});
				throw error;
			}
		}
	}

	return {
		get: <T = unknown>(path: string, options?: DokployRequestOptions) =>
			request<T>("GET", path, undefined, options),
		post: <T = unknown>(
			path: string,
			body?: unknown,
			options?: DokployRequestOptions,
		) => request<T>("POST", path, body, options),
	};
}
