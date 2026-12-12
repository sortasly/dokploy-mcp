import type { OAuthConfiguration } from "./config.ts";

export type ClientAuthMethod =
	"none" | "client_secret_post" | "client_secret_basic";

export interface OAuthClient {
	id: string;
	issuer: string;
	name: string;
	redirectUris: string[];
	scopes: string[];
	grantTypes: string[];
	authMethod: ClientAuthMethod;
	secretHash: string | null;
	createdAt: Date;
	approvedAt: Date | null;
}

export interface Authorization {
	idHash: string;
	browserHash: string;
	issuer: string;
	clientId: string;
	redirectUri: string;
	resource: string;
	scopes: string[];
	state: string | null;
	challenge: string;
	createdAt: Date;
	expiresAt: Date;
	subjectId: string | null;
	codeHash: string | null;
	codeExpiresAt: Date | null;
	consumedAt: Date | null;
	grantId: string | null;
}

export interface Grant {
	id: string;
	subjectId: string;
	issuer: string;
	clientId: string;
	redirectUri: string;
	resource: string;
	scopes: string[];
	createdAt: Date;
	expiresAt: Date;
	idleExpiresAt: Date;
	revokedAt: Date | null;
}

export interface Token {
	hash: string;
	grantId: string;
	kind: "access" | "refresh";
	scopes: string[];
	createdAt: Date;
	expiresAt: Date;
	consumedAt: Date | null;
}

export interface StoredToken {
	token: Token;
	grant: Grant;
}

export function activeGrant(grant: Grant, now: Date): boolean {
	return !grant.revokedAt && grant.expiresAt > now && grant.idleExpiresAt > now;
}

export interface OAuthStore {
	createClient(client: OAuthClient): Promise<boolean>;
	getClient(clientId: string): Promise<OAuthClient | undefined>;
	createAuthorization(authorization: Authorization): Promise<void>;
	getAuthorization(idHash: string): Promise<Authorization | undefined>;
	denyAuthorization(
		idHash: string,
		browserHash: string,
		now: Date,
	): Promise<boolean>;
	issueCode(
		idHash: string,
		browserHash: string,
		subjectId: string,
		codeHash: string,
		expiresAt: Date,
		now: Date,
	): Promise<boolean>;
	getCode(codeHash: string): Promise<Authorization | undefined>;
	/**
	 * Atomically consume a bound code and insert its grant and tokens.
	 * Reusing an already consumed code revokes the issued grant.
	 */
	redeemCode(
		authorization: Authorization,
		grant: Grant,
		tokens: Token[],
		now: Date,
	): Promise<boolean>;
	getToken(
		hash: string,
		kind: "access" | "refresh",
	): Promise<StoredToken | undefined>;
	/**
	 * Atomically rotate a refresh token and update grant scopes.
	 * Reusing a consumed refresh token revokes the entire grant family.
	 */
	rotateRefresh(
		previous: StoredToken,
		scopes: string[],
		tokens: Token[],
		idleExpiresAt: Date,
		now: Date,
	): Promise<boolean>;
	revokeGrant(grantId: string, now: Date): Promise<void>;
	revokeSubject(
		subjectId: string,
		config: OAuthConfiguration,
		now: Date,
	): Promise<number>;
	close?(): void;
}
