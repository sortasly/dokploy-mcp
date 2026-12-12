export const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const OAUTH_STATE_TTL_MS = 5 * 60 * 1000;
export const OAUTH_STATE_MAX_AGE_SECONDS = OAUTH_STATE_TTL_MS / 1000;
const CSRF_TOKEN_MAX_LENGTH = 512;
const IV_BYTE_LENGTH = 12;

export interface UserSession {
	userId: string;
	username: string;
	displayName?: string;
	avatar?: string;
}

export interface VerifiedSession {
	session: UserSession;
	expiresAt: number;
}

export interface CookieOptions {
	httpOnly?: boolean;
	secure?: boolean;
	sameSite?: "lax" | "strict" | "none";
	path?: string;
	maxAge?: number;
}

let cachedKey: { secret: string; key: CryptoKey } | null = null;

function encodeBase64Url(bytes: Uint8Array): string {
	return bytes.toBase64({
		alphabet: "base64url",
		omitPadding: true,
	});
}

function decodeBase64Url(value: string): Uint8Array<ArrayBuffer> {
	if (
		!/^[A-Za-z0-9_-]+$/.test(value) ||
		value.length % 4 === 1 ||
		value.length > 16_384
	) {
		throw new SyntaxError("Invalid base64url value");
	}
	return Uint8Array.fromBase64(
		value.padEnd(value.length + ((4 - (value.length % 4)) % 4), "="),
		{
			alphabet: "base64url",
			lastChunkHandling: "strict",
		},
	);
}

async function getEncryptionKey(secret: string): Promise<CryptoKey> {
	const trimmed = secret.trim();
	if (!trimmed) {
		throw new Error("SESSION_SECRET is required");
	}
	if (cachedKey?.secret === secret) {
		return cachedKey.key;
	}
	const hash = await crypto.subtle.digest(
		"SHA-256",
		new TextEncoder().encode(secret),
	);
	const key = await crypto.subtle.importKey(
		"raw",
		hash,
		{ name: "AES-GCM" },
		false,
		["encrypt", "decrypt"],
	);
	cachedKey = { secret, key };
	return key;
}

function isSessionPayload(
	payload: unknown,
): payload is UserSession & { exp: number } {
	if (!payload || typeof payload !== "object") {
		return false;
	}
	const candidate = payload as Record<string, unknown>;
	return (
		typeof candidate.userId === "string" &&
		/^\d{17,20}$/.test(candidate.userId) &&
		typeof candidate.username === "string" &&
		candidate.username.length > 0 &&
		typeof candidate.exp === "number" &&
		Number.isFinite(candidate.exp) &&
		(candidate.avatar === undefined || typeof candidate.avatar === "string") &&
		(candidate.displayName === undefined ||
			typeof candidate.displayName === "string")
	);
}

export async function signSession(
	data: UserSession,
	secret: string,
	now: number = Date.now(),
): Promise<string> {
	const payload = JSON.stringify({ ...data, exp: now + SESSION_TTL_MS });
	const iv = crypto.getRandomValues(new Uint8Array(IV_BYTE_LENGTH));
	const encrypted = await crypto.subtle.encrypt(
		{ name: "AES-GCM", iv },
		await getEncryptionKey(secret),
		new TextEncoder().encode(payload),
	);
	return `${encodeBase64Url(iv)}.${encodeBase64Url(new Uint8Array(encrypted))}`;
}

export async function verifySessionDetails(
	token: string,
	secret: string,
	now: number = Date.now(),
): Promise<VerifiedSession | null> {
	try {
		const parts = token.split(".");
		if (parts.length !== 2) {
			return null;
		}
		const [ivString, encryptedString] = parts;
		if (!ivString || !encryptedString) {
			return null;
		}
		const iv = decodeBase64Url(ivString);
		if (iv.byteLength !== IV_BYTE_LENGTH) {
			return null;
		}
		const decrypted = await crypto.subtle.decrypt(
			{ name: "AES-GCM", iv },
			await getEncryptionKey(secret),
			decodeBase64Url(encryptedString),
		);
		const payload: unknown = JSON.parse(new TextDecoder().decode(decrypted));
		if (!isSessionPayload(payload) || payload.exp <= now) {
			return null;
		}
		return {
			session: {
				userId: payload.userId,
				username: payload.username,
				...(payload.displayName === undefined
					? {}
					: { displayName: payload.displayName }),
				...(payload.avatar === undefined ? {} : { avatar: payload.avatar }),
			},
			expiresAt: payload.exp,
		};
	} catch {
		return null;
	}
}

export async function verifySession(
	token: string,
	secret: string,
	now: number = Date.now(),
): Promise<UserSession | null> {
	const verified = await verifySessionDetails(token, secret, now);
	return verified?.session ?? null;
}

export function generateCsrfToken(
	secret: string,
	expiresInMs: number = SESSION_TTL_MS,
): string {
	if (!secret || expiresInMs <= 0) {
		throw new Error("A non-empty secret and positive lifetime are required");
	}
	return Bun.CSRF.generate(secret, {
		algorithm: "sha256",
		encoding: "base64url",
		expiresIn: expiresInMs,
	});
}

export function verifyCsrfToken(
	secret: string,
	csrfToken: string | null | undefined,
	maxAgeMs: number = SESSION_TTL_MS,
): boolean {
	if (
		!secret ||
		!csrfToken ||
		csrfToken.length > CSRF_TOKEN_MAX_LENGTH ||
		maxAgeMs <= 0
	) {
		return false;
	}
	return Bun.CSRF.verify(csrfToken, {
		secret,
		algorithm: "sha256",
		encoding: "base64url",
		maxAge: maxAgeMs,
	});
}

export function sessionCookieName(production: boolean): string {
	return production ? "__Host-dokploy_mcp_session" : "dokploy_mcp_session";
}

export function getCookie(request: Request, name: string): string | undefined {
	const header = request.headers.get("cookie");
	if (!header) {
		return undefined;
	}
	const cookies = new Bun.CookieMap(header);
	return cookies.get(name) ?? undefined;
}

export function serializeCookie(
	name: string,
	value: string,
	options: CookieOptions = {},
): string {
	const cookie = new Bun.Cookie(name, value, {
		httpOnly: options.httpOnly ?? true,
		secure: options.secure ?? false,
		sameSite: options.sameSite ?? "lax",
		path: options.path ?? "/",
		...(options.maxAge !== undefined ? { maxAge: options.maxAge } : {}),
	});
	return cookie.serialize();
}

export function appendCookie(
	response: Response,
	name: string,
	value: string,
	options: CookieOptions = {},
): Response {
	response.headers.append("Set-Cookie", serializeCookie(name, value, options));
	return response;
}

export function clearCookie(
	response: Response,
	name: string,
	secure: boolean,
): Response {
	return appendCookie(response, name, "", {
		httpOnly: true,
		secure,
		sameSite: "lax",
		path: "/",
		maxAge: 0,
	});
}

export function redirectResponse(
	location: string | URL,
	status = 303,
): Response {
	return new Response(null, {
		status,
		headers: {
			Location: typeof location === "string" ? location : location.toString(),
		},
	});
}
