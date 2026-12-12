import { createLogger } from "../logger.ts";
import type { OAuthConfiguration } from "./config.ts";
import { constantTimeEqual } from "./credentials.ts";
import { oauthResponse } from "./http.ts";
import {
	appendCookie,
	clearCookie,
	generateCsrfToken,
	getCookie,
	OAUTH_STATE_MAX_AGE_SECONDS,
	OAUTH_STATE_TTL_MS,
	redirectResponse,
	SESSION_TTL_MS,
	sessionCookieName,
	signSession,
	verifyCsrfToken,
} from "./session.ts";
import { oauthPage } from "./views.ts";

const logger = createLogger("Discord-OAuth");

const DISCORD_AUTHORIZE_URL = "https://discord.com/api/oauth2/authorize";
const DISCORD_TOKEN_URL = "https://discord.com/api/oauth2/token";
const DISCORD_USER_URL = "https://discord.com/api/v10/users/@me";
const DISCORD_TIMEOUT_MS = 10_000;
const DISCORD_MAX_JSON_BYTES = 64 * 1024;
const DISCORD_STATE_BYTES = 32;

export interface DiscordOAuthOptions {
	fetchFn?: typeof fetch;
	checkSubject: (userId: string) => Promise<boolean> | boolean;
	clock?: () => Date;
}

export function discordStateCookieName(production: boolean): string {
	return production ? "__Host-discord_oauth_state" : "discord_oauth_state";
}

export function discordReturnCookieName(production: boolean): string {
	return production ? "__Host-discord_oauth_return" : "discord_oauth_return";
}

export function safeReturnPath(value: string | null | undefined): string {
	if (!value || value.length > 2_048) {
		return "/auth/mcp/connections";
	}
	const containsUnsafeCharacter = Array.from(value).some((character) => {
		const codePoint = character.charCodeAt(0);
		return character === "\\" || codePoint <= 0x1f || codePoint === 0x7f;
	});
	return value.startsWith("/") &&
		!value.startsWith("//") &&
		!containsUnsafeCharacter
		? value
		: "/auth/mcp/connections";
}

export async function readBoundedJsonResponse(
	response: Response,
	maxBytes: number = DISCORD_MAX_JSON_BYTES,
): Promise<unknown> {
	const declaredLength = Number(response.headers.get("content-length"));
	if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
		throw new Error("Provider response is too large");
	}
	const reader = response.body?.getReader();
	if (!reader) {
		throw new Error("Provider response body is missing");
	}
	const decoder = new TextDecoder("utf-8", { fatal: true });
	let totalBytes = 0;
	let text = "";
	try {
		while (true) {
			const { done, value } = await reader.read();
			if (done) {
				break;
			}
			totalBytes += value.byteLength;
			if (totalBytes > maxBytes) {
				await reader.cancel();
				throw new Error("Provider response is too large");
			}
			text += decoder.decode(value, { stream: true });
		}
		text += decoder.decode();
	} finally {
		reader.releaseLock();
	}
	try {
		return JSON.parse(text);
	} catch {
		throw new Error("Provider returned invalid JSON");
	}
}

function createDiscordState(): { state: string; cookieValue: string } {
	const verifier = crypto
		.getRandomValues(new Uint8Array(DISCORD_STATE_BYTES))
		.toBase64({
			alphabet: "base64url",
			omitPadding: true,
		});
	const state = generateCsrfToken(verifier, OAUTH_STATE_TTL_MS);
	return {
		state,
		cookieValue: `${verifier}.${state}`,
	};
}

function verifyDiscordState(
	cookieValue: string | undefined,
	suppliedState: string | null,
): boolean {
	if (!cookieValue || !suppliedState) {
		return false;
	}
	const parts = cookieValue.split(".");
	if (parts.length !== 2) {
		return false;
	}
	const [verifier, expectedState] = parts;
	if (!verifier || verifier.length !== 43 || !expectedState) {
		return false;
	}
	if (!constantTimeEqual(expectedState, suppliedState)) {
		return false;
	}
	return verifyCsrfToken(verifier, suppliedState, OAUTH_STATE_TTL_MS);
}

function tempCookieOptions(production: boolean) {
	return {
		httpOnly: true,
		secure: production,
		sameSite: "lax" as const,
		path: "/",
		maxAge: OAUTH_STATE_MAX_AGE_SECONDS,
	};
}

export async function discordLoginHandler(
	request: Request,
	config: OAuthConfiguration,
): Promise<Response> {
	const url = new URL(request.url);
	const returnPath = safeReturnPath(url.searchParams.get("state"));
	const { state, cookieValue } = createDiscordState();

	const authorizeUrl = new URL(DISCORD_AUTHORIZE_URL);
	authorizeUrl.searchParams.set("client_id", config.discordClientId);
	authorizeUrl.searchParams.set(
		"redirect_uri",
		`${config.issuer}/auth/discord/callback`,
	);
	authorizeUrl.searchParams.set("response_type", "code");
	authorizeUrl.searchParams.set("scope", "identify");
	authorizeUrl.searchParams.set("state", state);

	const response = redirectResponse(authorizeUrl, 303);
	appendCookie(
		response,
		discordStateCookieName(config.production),
		cookieValue,
		tempCookieOptions(config.production),
	);
	appendCookie(
		response,
		discordReturnCookieName(config.production),
		returnPath,
		tempCookieOptions(config.production),
	);
	return oauthResponse(response);
}

export async function discordCallbackHandler(
	request: Request,
	config: OAuthConfiguration,
	options: DiscordOAuthOptions,
): Promise<Response> {
	const fetchFn = options.fetchFn ?? fetch;
	const clock = options.clock ?? (() => new Date());
	const stateCookie = getCookie(
		request,
		discordStateCookieName(config.production),
	);
	const returnCookie = getCookie(
		request,
		discordReturnCookieName(config.production),
	);

	const clearTempCookies = (response: Response): Response => {
		clearCookie(
			response,
			discordStateCookieName(config.production),
			config.production,
		);
		clearCookie(
			response,
			discordReturnCookieName(config.production),
			config.production,
		);
		return oauthResponse(response);
	};

	const url = new URL(request.url);
	const code = url.searchParams.get("code");
	const state = url.searchParams.get("state");

	if (!verifyDiscordState(stateCookie, state)) {
		return clearTempCookies(
			oauthPage(
				"Sign-in expired",
				"<h1>Sign-in expired</h1><p>The Discord login state did not match or expired. Start again from your MCP client.</p>",
				400,
			),
		);
	}

	if (!code || code.length > 512) {
		return clearTempCookies(
			oauthPage(
				"Sign-in incomplete",
				"<h1>Sign-in incomplete</h1><p>Discord did not return an authorisation code. Start again from your MCP client.</p>",
				400,
			),
		);
	}

	try {
		const tokenResponse = await fetchFn(DISCORD_TOKEN_URL, {
			method: "POST",
			headers: { "Content-Type": "application/x-www-form-urlencoded" },
			body: new URLSearchParams({
				client_id: config.discordClientId,
				client_secret: config.discordClientSecret,
				grant_type: "authorization_code",
				code,
				redirect_uri: `${config.issuer}/auth/discord/callback`,
			}),
			signal: AbortSignal.timeout(DISCORD_TIMEOUT_MS),
		});
		if (!tokenResponse.ok) {
			return clearTempCookies(
				oauthPage(
					"Discord sign-in failed",
					"<h1>Discord sign-in failed</h1><p>Unable to exchange the Discord authorisation code. Please try again.</p>",
					502,
				),
			);
		}
		const tokenData = await readBoundedJsonResponse(tokenResponse);
		if (
			!tokenData ||
			typeof tokenData !== "object" ||
			!("access_token" in tokenData) ||
			typeof tokenData.access_token !== "string" ||
			tokenData.access_token.length === 0 ||
			tokenData.access_token.length > 4_096
		) {
			return clearTempCookies(
				oauthPage(
					"Discord sign-in failed",
					"<h1>Discord sign-in failed</h1><p>Discord returned an invalid token payload.</p>",
					502,
				),
			);
		}

		const userResponse = await fetchFn(DISCORD_USER_URL, {
			headers: { Authorization: `Bearer ${tokenData.access_token}` },
			signal: AbortSignal.timeout(DISCORD_TIMEOUT_MS),
		});
		if (!userResponse.ok) {
			return clearTempCookies(
				oauthPage(
					"Discord profile unavailable",
					"<h1>Discord profile unavailable</h1><p>Unable to read your Discord identity. Please try again.</p>",
					502,
				),
			);
		}
		const discordUser = await readBoundedJsonResponse(userResponse);
		if (
			!discordUser ||
			typeof discordUser !== "object" ||
			!("id" in discordUser) ||
			typeof discordUser.id !== "string" ||
			!/^\d{17,20}$/.test(discordUser.id) ||
			!("username" in discordUser) ||
			typeof discordUser.username !== "string" ||
			discordUser.username.length === 0 ||
			("global_name" in discordUser &&
				discordUser.global_name !== null &&
				discordUser.global_name !== undefined &&
				typeof discordUser.global_name !== "string") ||
			("avatar" in discordUser &&
				discordUser.avatar !== null &&
				discordUser.avatar !== undefined &&
				typeof discordUser.avatar !== "string")
		) {
			return clearTempCookies(
				oauthPage(
					"Discord profile invalid",
					"<h1>Discord profile invalid</h1><p>Discord returned an unexpected user profile.</p>",
					502,
				),
			);
		}

		if (!(await options.checkSubject(discordUser.id))) {
			return clearTempCookies(
				oauthPage(
					"Access denied",
					"<h1>Access denied</h1><p>Your Discord account is not on the allowlist for this Dokploy MCP server.</p>",
					403,
				),
			);
		}

		const rawAvatar =
			"avatar" in discordUser &&
			typeof discordUser.avatar === "string" &&
			/^[a-zA-Z0-9_-]+$/.test(discordUser.avatar)
				? discordUser.avatar
				: undefined;
		const avatarUrl = rawAvatar
			? `https://cdn.discordapp.com/avatars/${discordUser.id}/${rawAvatar}.png`
			: undefined;
		const displayName =
			"global_name" in discordUser &&
			typeof discordUser.global_name === "string" &&
			discordUser.global_name.length > 0
				? discordUser.global_name
				: discordUser.username;

		const sessionValue = await signSession(
			{
				userId: discordUser.id,
				username: discordUser.username,
				displayName,
				...(avatarUrl ? { avatar: avatarUrl } : {}),
			},
			config.sessionSecret,
			clock().getTime(),
		);

		const destination = new URL(safeReturnPath(returnCookie), config.issuer);
		const response = redirectResponse(destination, 303);
		appendCookie(response, sessionCookieName(config.production), sessionValue, {
			httpOnly: true,
			secure: config.production,
			sameSite: "lax",
			path: "/",
			maxAge: SESSION_TTL_MS / 1_000,
		});
		return clearTempCookies(response);
	} catch (error) {
		logger.error("Discord OAuth callback failed", {
			error: error instanceof Error ? error.message : "Unknown error",
		});
		return clearTempCookies(
			oauthPage(
				"Sign-in failed",
				"<h1>Sign-in failed</h1><p>An unexpected error occurred while signing in with Discord.</p>",
				503,
			),
		);
	}
}

export async function discordLogoutHandler(
	request: Request,
	config: OAuthConfiguration,
): Promise<Response> {
	if (request.method === "GET") {
		return oauthResponse(
			oauthPage(
				"Sign out",
				'<h1>Sign out</h1><p>Sign out of your Dokploy MCP browser session.</p><form method="post" action="/auth/discord/logout"><button type="submit">Sign out</button></form>',
			),
		);
	}
	if (request.method !== "POST") {
		return oauthResponse(
			new Response(null, { status: 405, headers: { Allow: "GET, POST" } }),
		);
	}
	if (request.headers.get("origin") !== config.issuer) {
		return oauthResponse(
			Response.json({ error: "Invalid origin" }, { status: 403 }),
		);
	}
	const response = oauthPage(
		"Signed out",
		"<h1>Signed out</h1><p>Your browser session has been cleared.</p>",
	);
	clearCookie(
		response,
		sessionCookieName(config.production),
		config.production,
	);
	return oauthResponse(response);
}
