import {
	InvalidClientError,
	InvalidGrantError,
	InvalidRequestError,
	UnsupportedGrantTypeError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { OAuthTokensSchema } from "@modelcontextprotocol/sdk/shared/auth.js";
import type { McpPrincipal, McpScope } from "../types.ts";
import { validateBinding } from "./authorization.ts";
import {
	authenticateClient,
	type ClientAuthentication,
	resolveClient,
} from "./clients.ts";
import {
	ACCESS_TTL_MS,
	GRANT_TTL_MS,
	type OAuthConfiguration,
	REFRESH_IDLE_TTL_MS,
	validatedScopes,
} from "./config.ts";
import {
	credential,
	digest,
	isCredential,
	matchesChallenge,
} from "./credentials.ts";
import {
	activeGrant,
	type Grant,
	type OAuthStore,
	type Token,
} from "./types.ts";

export class OAuthTokens {
	constructor(
		readonly config: OAuthConfiguration,
		readonly store: OAuthStore,
		private readonly checkSubject: (
			userId: string,
		) => Promise<boolean> | boolean,
		private readonly clock: () => Date = () => new Date(),
	) {}

	private async boundGrant(grant: Grant): Promise<boolean> {
		if (!(
			isCredential(grant.id, "grant") &&
			grant.issuer === this.config.issuer &&
			grant.resource === this.config.resource
		)) {
			return false;
		}
		try {
			const client = await resolveClient(
				this.config,
				this.store,
				grant.clientId,
				this.clock(),
			);
			return client.redirectUris.includes(grant.redirectUri);
		} catch (error) {
			if (error instanceof InvalidClientError) {
				return false;
			}
			throw error;
		}
	}

	private async subjectAllowed(grant: Grant, now: Date): Promise<boolean> {
		if (await this.checkSubject(grant.subjectId)) {
			return true;
		}
		await this.store.revokeGrant(grant.id, now);
		return false;
	}

	private mint(grant: Grant, scopes: string[], now: Date, allowRefresh = true) {
		const access = credential("access");
		const refresh = credential("refresh");
		const accessExpiry = new Date(
			Math.min(grant.expiresAt.getTime(), now.getTime() + ACCESS_TTL_MS),
		);
		const idleExpiry = new Date(
			Math.min(grant.expiresAt.getTime(), now.getTime() + REFRESH_IDLE_TTL_MS),
		);
		const tokens: Token[] = [
			{
				hash: digest(access),
				grantId: grant.id,
				kind: "access",
				scopes,
				createdAt: now,
				expiresAt: accessExpiry,
				consumedAt: null,
			},
			{
				hash: digest(refresh),
				grantId: grant.id,
				kind: "refresh",
				scopes,
				createdAt: now,
				expiresAt: idleExpiry,
				consumedAt: null,
			},
		];
		const response = OAuthTokensSchema.parse({
			access_token: access,
			token_type: "Bearer",
			expires_in: Math.floor((accessExpiry.getTime() - now.getTime()) / 1_000),
			...(allowRefresh ? { refresh_token: refresh } : {}),
			scope: scopes.join(" "),
		});
		return {
			tokens: allowRefresh
				? tokens
				: tokens.filter((token) => token.kind === "access"),
			idleExpiry,
			response: { ...response, resource: this.config.resource },
		};
	}

	async exchange(
		params: Record<string, string>,
		authentication?: ClientAuthentication,
	) {
		let boundParams = params;
		if (authentication) {
			if (
				boundParams.client_id !== undefined &&
				boundParams.client_id !== authentication.clientId
			) {
				throw new InvalidClientError("Conflicting client identities.");
			}
			boundParams = { ...boundParams, client_id: authentication.clientId };
		}
		const now = this.clock();
		const client = await validateBinding(
			boundParams,
			this.config,
			this.store,
			now,
			boundParams.grant_type === "authorization_code",
			boundParams.grant_type !== "refresh_token",
		);
		authenticateClient(client, boundParams, authentication);
		if (
			!boundParams.grant_type ||
			!client.grantTypes.includes(boundParams.grant_type)
		) {
			throw new UnsupportedGrantTypeError(
				"Grant type is not registered for this client.",
			);
		}

		if (boundParams.grant_type === "authorization_code") {
			if (
				!isCredential(boundParams.code ?? "", "code") ||
				!boundParams.code_verifier
			) {
				throw new InvalidGrantError("Invalid authorisation code or verifier.");
			}
			const row = await this.store.getCode(digest(boundParams.code!));
			if (
				!row?.subjectId ||
				row.issuer !== this.config.issuer ||
				row.clientId !== boundParams.client_id ||
				row.resource !== boundParams.resource ||
				row.redirectUri !== boundParams.redirect_uri ||
				!matchesChallenge(boundParams.code_verifier, row.challenge)
			) {
				throw new InvalidGrantError("Invalid authorisation code or verifier.");
			}
			if (row.consumedAt) {
				if (row.grantId) {
					await this.store.revokeGrant(row.grantId, this.clock());
				}
				throw new InvalidGrantError("Authorisation code was already used.");
			}
			const scopes = validatedScopes(
				row.scopes.join(" "),
				this.config.approvedScopes.filter((scope) =>
					client.scopes.includes(scope),
				),
			);
			if (
				boundParams.scope !== undefined &&
				boundParams.scope !== scopes.join(" ")
			) {
				throw new InvalidRequestError(
					"Code scopes cannot be changed during exchange.",
				);
			}
			const grant: Grant = {
				id: credential("grant"),
				subjectId: row.subjectId,
				issuer: row.issuer,
				clientId: row.clientId,
				redirectUri: row.redirectUri,
				resource: row.resource,
				scopes,
				createdAt: now,
				expiresAt: new Date(now.getTime() + GRANT_TTL_MS),
				idleExpiresAt: new Date(now.getTime() + REFRESH_IDLE_TTL_MS),
				revokedAt: null,
			};
			if (!(await this.subjectAllowed(grant, now))) {
				throw new InvalidGrantError(
					"Current allowlisted Discord access is required.",
				);
			}
			const issuedAt = this.clock();
			const minted = this.mint(
				grant,
				scopes,
				issuedAt,
				client.grantTypes.includes("refresh_token"),
			);
			if (!(await this.store.redeemCode(row, grant, minted.tokens, issuedAt))) {
				throw new InvalidGrantError(
					"Authorisation code is expired or already used.",
				);
			}
			return minted.response;
		}

		if (boundParams.grant_type === "refresh_token") {
			if (!isCredential(boundParams.refresh_token ?? "", "refresh")) {
				throw new InvalidGrantError("Invalid refresh token.");
			}
			const previous = await this.store.getToken(
				digest(boundParams.refresh_token!),
				"refresh",
			);
			if (
				!previous ||
				previous.grant.clientId !== client.id ||
				!(await this.boundGrant(previous.grant)) ||
				!activeGrant(previous.grant, now)
			) {
				throw new InvalidGrantError("Refresh grant is unavailable.");
			}
			if (previous.token.consumedAt) {
				await this.store.revokeGrant(previous.grant.id, this.clock());
				throw new InvalidGrantError("Refresh token was already used.");
			}
			if (!(await this.subjectAllowed(previous.grant, now))) {
				throw new InvalidGrantError(
					"Current allowlisted Discord access is required.",
				);
			}
			const available = previous.grant.scopes.filter(
				(scope) =>
					previous.token.scopes.includes(scope) &&
					client.scopes.includes(scope) &&
					this.config.approvedScopes.includes(scope as McpScope),
			);
			const scopes = validatedScopes(
				boundParams.scope ?? available.join(" "),
				available,
			);
			const rotatedAt = this.clock();
			const minted = this.mint(previous.grant, scopes, rotatedAt);
			if (
				!(await this.store.rotateRefresh(
					previous,
					scopes,
					minted.tokens,
					minted.idleExpiry,
					rotatedAt,
				))
			) {
				throw new InvalidGrantError(
					"Refresh token is expired or already used.",
				);
			}
			return minted.response;
		}

		throw new UnsupportedGrantTypeError(
			"Only authorization_code and refresh_token grants are supported.",
		);
	}

	async verifyAccess(value: string): Promise<McpPrincipal | null> {
		if (!isCredential(value, "access")) {
			return null;
		}
		let stored = await this.store.getToken(digest(value), "access");
		let now = this.clock();
		if (
			!stored ||
			stored.token.consumedAt ||
			stored.token.expiresAt <= now ||
			!activeGrant(stored.grant, now) ||
			!(await this.boundGrant(stored.grant))
		) {
			return null;
		}
		if (!(await this.subjectAllowed(stored.grant, now))) {
			return null;
		}
		// Re-read after live subject check to observe concurrent revocation or expiry.
		stored = await this.store.getToken(digest(value), "access");
		now = this.clock();
		if (
			!stored ||
			stored.token.consumedAt ||
			stored.token.expiresAt <= now ||
			!activeGrant(stored.grant, now) ||
			!(await this.boundGrant(stored.grant))
		) {
			return null;
		}
		const scopes = stored.token.scopes.filter(
			(scope) =>
				stored.grant.scopes.includes(scope) &&
				this.config.approvedScopes.includes(scope as McpScope),
		) as McpScope[];
		if (!scopes.includes("dokploy.read")) {
			return null;
		}
		return {
			mode: "oauth",
			userId: stored.grant.subjectId,
			scopes,
			grantId: stored.grant.id,
		};
	}

	async revoke(
		value: string,
		clientId: string,
		params: Record<string, string> = {},
		authentication?: ClientAuthentication,
	): Promise<void> {
		if (authentication && clientId !== authentication.clientId) {
			throw new InvalidClientError("Conflicting client identities.");
		}
		const client = await resolveClient(
			this.config,
			this.store,
			clientId,
			this.clock(),
		);
		authenticateClient(client, params, authentication);
		const kind = isCredential(value, "access")
			? "access"
			: isCredential(value, "refresh")
				? "refresh"
				: null;
		if (!kind) {
			return;
		}
		const stored = await this.store.getToken(digest(value), kind);
		if (
			stored &&
			stored.grant.clientId === client.id &&
			(await this.boundGrant(stored.grant))
		) {
			await this.store.revokeGrant(stored.grant.id, this.clock());
		}
	}
}
