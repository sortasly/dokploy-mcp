export type CredentialKind =
	| "tx"
	| "browser"
	| "code"
	| "access"
	| "refresh"
	| "grant"
	| "client"
	| "secret";

const CREDENTIAL_PREFIX = "dokploy2";
const RANDOM_BYTE_LENGTH = 32;

export function credential(kind: CredentialKind): string {
	const bytes = crypto.getRandomValues(new Uint8Array(RANDOM_BYTE_LENGTH));
	const encoded = bytes.toBase64({
		alphabet: "base64url",
		omitPadding: true,
	});
	return `${CREDENTIAL_PREFIX}_${kind}_${encoded}`;
}

export function isCredential(value: string, kind: CredentialKind): boolean {
	return new RegExp(`^${CREDENTIAL_PREFIX}_${kind}_[A-Za-z0-9_-]{43}$`).test(
		value,
	);
}

export function digest(value: string): string {
	return new Bun.CryptoHasher("sha256").update(value).digest("hex");
}

function sha256Bytes(value: string): Uint8Array {
	return new Uint8Array(new Bun.CryptoHasher("sha256").update(value).digest());
}

/**
 * Constant-time string comparison using fixed-length SHA-256 digests so
 * neither timing nor length differences leak secret material.
 */
export function constantTimeEqual(left: string, right: string): boolean {
	const leftHash = sha256Bytes(left);
	const rightHash = sha256Bytes(right);
	let difference = 0;
	for (let i = 0; i < leftHash.length; i++) {
		difference |= (leftHash[i] ?? 0) ^ (rightHash[i] ?? 0);
	}
	return difference === 0;
}

export function matchesBearer(
	authorizationHeader: string,
	expectedToken: string,
): boolean {
	if (!expectedToken || !authorizationHeader.startsWith("Bearer ")) {
		return false;
	}
	const supplied = authorizationHeader.slice(7);
	if (!supplied) {
		return false;
	}
	return constantTimeEqual(supplied, expectedToken);
}

export function pkceChallenge(verifier: string): string {
	return sha256Bytes(verifier).toBase64({
		alphabet: "base64url",
		omitPadding: true,
	});
}

export function matchesChallenge(verifier: string, challenge: string): boolean {
	if (
		!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) ||
		!/^[A-Za-z0-9_-]{43}$/.test(challenge)
	) {
		return false;
	}
	return constantTimeEqual(pkceChallenge(verifier), challenge);
}
