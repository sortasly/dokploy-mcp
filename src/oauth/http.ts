import {
	InvalidClientError,
	InvalidRequestError,
	OAuthError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { OAuthTokenRevocationRequestSchema } from "@modelcontextprotocol/sdk/shared/auth.js";
import { privateMcpResponse } from "../http/security.ts";
import { createLogger } from "../logger.ts";
import { singleParameters } from "./authorization.ts";
import { type ClientAuthentication, registerClient } from "./clients.ts";
import type { OAuthConfiguration } from "./config.ts";
import type { OAuthTokens } from "./tokens.ts";
import type { OAuthStore } from "./types.ts";

const logger = createLogger("OAuth");

const MAX_OAUTH_BODY_BYTES = 8_192;

export class OAuthBrowserError extends InvalidRequestError {
	constructor(readonly reason: "origin_mismatch" | "csrf_invalid") {
		super("The approval expired or came from another browser. Start again.");
	}
}

export function oauthResponse(response: Response): Response {
	// Using no-referrer makes browser form POSTs send Origin: null.
	// Use strict-origin for HTML pages so CSRF Origin checks succeed without
	// leaking paths or query parameters.
	response.headers.set(
		"Referrer-Policy",
		response.headers.get("content-type")?.startsWith("text/html")
			? "strict-origin"
			: "no-referrer",
	);
	response.headers.set("X-Content-Type-Options", "nosniff");
	response.headers.set("X-Frame-Options", "DENY");
	return privateMcpResponse(response);
}

export function oauthRoute(handler: (request: Request) => Promise<Response>) {
	return async (request: Request): Promise<Response> => {
		const url = new URL(request.url);
		const requestId = crypto.randomUUID();
		try {
			const response = await handler(request);
			response.headers.set("X-Request-Id", requestId);
			return oauthResponse(response);
		} catch (error) {
			if (error instanceof OAuthError) {
				const body = error.toResponseObject();
				const basic =
					error instanceof InvalidClientError &&
					request.headers.has("authorization");
				logger.warn("OAuth request rejected", {
					requestId,
					path: url.pathname,
					method: request.method,
					oauthError: body.error,
					...(error instanceof OAuthBrowserError
						? { reason: error.reason }
						: {}),
				});
				return oauthResponse(
					Response.json(body, {
						status: basic ? 401 : 400,
						headers: {
							"X-Request-Id": requestId,
							...(basic
								? { "WWW-Authenticate": 'Basic realm="dokploy-oauth"' }
								: {}),
						},
					}),
				);
			}
			logger.error("OAuth service unavailable", {
				requestId,
				path: url.pathname,
				method: request.method,
			});
			return oauthResponse(
				Response.json(
					{
						error: "server_error",
						error_description: "OAuth service unavailable.",
						requestId,
					},
					{ status: 503, headers: { "X-Request-Id": requestId } },
				),
			);
		}
	};
}

/** Count streamed bytes as well as Content-Length because headers may be absent or untrusted. */
async function readBoundedOAuthBody(request: Request): Promise<string> {
	const declaredLength = Number(request.headers.get("content-length"));
	if (
		Number.isFinite(declaredLength) &&
		declaredLength > MAX_OAUTH_BODY_BYTES
	) {
		throw new InvalidRequestError("OAuth request is too large.");
	}
	const reader = request.body?.getReader();
	if (!reader) {
		throw new InvalidRequestError("OAuth request body is required.");
	}
	const decoder = new TextDecoder("utf-8", { fatal: true });
	let bytes = 0;
	let body = "";
	try {
		while (true) {
			request.signal.throwIfAborted();
			const { done, value } = await reader.read();
			if (done) {
				break;
			}
			bytes += value.byteLength;
			if (bytes > MAX_OAUTH_BODY_BYTES) {
				await reader.cancel();
				throw new InvalidRequestError("OAuth request is too large.");
			}
			body += decoder.decode(value, { stream: true });
		}
		body += decoder.decode();
	} catch (error) {
		await reader.cancel().catch(() => undefined);
		if (error instanceof InvalidRequestError) {
			throw error;
		}
		throw new InvalidRequestError("Invalid OAuth request body.");
	} finally {
		reader.releaseLock();
	}
	return body;
}

export async function formParameters(
	request: Request,
	allowClientAuthentication = false,
): Promise<Record<string, string>> {
	if (!allowClientAuthentication && request.headers.has("authorization")) {
		throw new InvalidClientError("Client authentication is not accepted here.");
	}
	const mediaType = request.headers
		.get("content-type")
		?.split(";")[0]
		?.trim()
		.toLowerCase();
	if (mediaType !== "application/x-www-form-urlencoded") {
		throw new InvalidRequestError("A form-encoded OAuth request is required.");
	}
	const query = new URLSearchParams(await readBoundedOAuthBody(request));
	return singleParameters(query);
}

export function clientAuthentication(
	request: Request,
): ClientAuthentication | undefined {
	const value = request.headers.get("authorization");
	if (value === null) {
		return undefined;
	}
	if (value.length > 4_096 || !/^Basic [A-Za-z0-9+/]+={0,2}$/i.test(value)) {
		throw new InvalidClientError("Invalid client authentication.");
	}
	try {
		const rawBytes = Uint8Array.fromBase64(value.slice(6), {
			lastChunkHandling: "strict",
		});
		const decoded = new TextDecoder("utf-8", { fatal: true }).decode(rawBytes);
		const separator = decoded.indexOf(":");
		if (separator < 1) {
			throw new Error("Missing client separator");
		}
		const decodePart = (part: string) =>
			decodeURIComponent(part.replaceAll("+", " "));
		return {
			method: "client_secret_basic",
			clientId: decodePart(decoded.slice(0, separator)),
			secret: decodePart(decoded.slice(separator + 1)),
		};
	} catch {
		throw new InvalidClientError("Invalid client authentication.");
	}
}

export async function registrationHandler(
	request: Request,
	config: OAuthConfiguration,
	store: OAuthStore,
	now: Date = new Date(),
): Promise<Response> {
	if (!config.dynamicRegistration) {
		return Response.json(
			{ error: "Registration is disabled" },
			{ status: 404 },
		);
	}
	const mediaType = request.headers
		.get("content-type")
		?.split(";")[0]
		?.trim()
		.toLowerCase();
	if (mediaType !== "application/json") {
		throw new InvalidRequestError("A JSON registration request is required.");
	}
	const body = await readBoundedOAuthBody(request);
	let value: unknown;
	try {
		value = JSON.parse(body);
	} catch {
		throw new InvalidRequestError("Invalid registration JSON.");
	}
	const registered = await registerClient(value, config, store, now);
	if (!registered) {
		return Response.json(
			{
				error: "temporarily_unavailable",
				error_description: "Client registration capacity reached. Retry later.",
			},
			{ status: 429, headers: { "Retry-After": "3600" } },
		);
	}
	return Response.json(registered, { status: 201 });
}

export async function tokenHandler(
	request: Request,
	service: OAuthTokens,
): Promise<Response> {
	const result = await service.exchange(
		await formParameters(request, true),
		clientAuthentication(request),
	);
	return Response.json(result);
}

export async function revocationHandler(
	request: Request,
	service: OAuthTokens,
): Promise<Response> {
	const params = await formParameters(request, true);
	const authentication = clientAuthentication(request);
	const clientId = params.client_id ?? authentication?.clientId;
	const parsed = OAuthTokenRevocationRequestSchema.safeParse(params);
	if (!parsed.success || !clientId) {
		throw new InvalidRequestError("Token and client_id are required.");
	}
	await service.revoke(parsed.data.token, clientId, params, authentication);
	return new Response(null, { status: 200 });
}
