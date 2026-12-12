import { Database } from "bun:sqlite";
import { MAX_REGISTERED_CLIENTS, UNAPPROVED_CLIENT_TTL_MS } from "./clients.ts";
import type { OAuthConfiguration } from "./config.ts";
import { isCredential } from "./credentials.ts";
import {
	activeGrant,
	type Authorization,
	type ClientAuthMethod,
	type Grant,
	type OAuthClient,
	type OAuthStore,
	type StoredToken,
	type Token,
} from "./types.ts";

interface ClientRow {
	id: string;
	issuer: string;
	name: string;
	redirect_uris: string;
	scopes: string;
	grant_types: string;
	auth_method: ClientAuthMethod;
	secret_hash: string | null;
	created_at: number;
	approved_at: number | null;
}

interface AuthorizationRow {
	id_hash: string;
	browser_hash: string;
	issuer: string;
	client_id: string;
	redirect_uri: string;
	resource: string;
	scopes: string;
	state: string | null;
	challenge: string;
	created_at: number;
	expires_at: number;
	subject_id: string | null;
	code_hash: string | null;
	code_expires_at: number | null;
	consumed_at: number | null;
	grant_id: string | null;
}

interface GrantRow {
	id: string;
	subject_id: string;
	issuer: string;
	client_id: string;
	redirect_uri: string;
	resource: string;
	scopes: string;
	created_at: number;
	expires_at: number;
	idle_expires_at: number;
	revoked_at: number | null;
}

interface TokenJoinRow {
	t_hash: string;
	t_grant_id: string;
	t_kind: "access" | "refresh";
	t_scopes: string;
	t_created_at: number;
	t_expires_at: number;
	t_consumed_at: number | null;
	g_id: string;
	g_subject_id: string;
	g_issuer: string;
	g_client_id: string;
	g_redirect_uri: string;
	g_resource: string;
	g_scopes: string;
	g_created_at: number;
	g_expires_at: number;
	g_idle_expires_at: number;
	g_revoked_at: number | null;
}

interface TokenRow {
	hash: string;
	grant_id: string;
	kind: "access" | "refresh";
	scopes: string;
	created_at: number;
	expires_at: number;
	consumed_at: number | null;
}

const SCHEMA_SQL = `
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS oauth_clients (
	id TEXT PRIMARY KEY,
	issuer TEXT NOT NULL,
	name TEXT NOT NULL,
	redirect_uris TEXT NOT NULL,
	scopes TEXT NOT NULL,
	grant_types TEXT NOT NULL,
	auth_method TEXT NOT NULL,
	secret_hash TEXT,
	created_at INTEGER NOT NULL,
	approved_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_oauth_clients_issuer
	ON oauth_clients (issuer, approved_at, created_at);

CREATE TABLE IF NOT EXISTS oauth_grants (
	id TEXT PRIMARY KEY,
	subject_id TEXT NOT NULL,
	issuer TEXT NOT NULL,
	client_id TEXT NOT NULL,
	redirect_uri TEXT NOT NULL,
	resource TEXT NOT NULL,
	scopes TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	idle_expires_at INTEGER NOT NULL,
	revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_oauth_grants_subject
	ON oauth_grants (subject_id, issuer, resource, revoked_at);
CREATE INDEX IF NOT EXISTS idx_oauth_grants_expires
	ON oauth_grants (expires_at);

CREATE TABLE IF NOT EXISTS oauth_authorizations (
	id_hash TEXT PRIMARY KEY,
	browser_hash TEXT NOT NULL,
	issuer TEXT NOT NULL,
	client_id TEXT NOT NULL,
	redirect_uri TEXT NOT NULL,
	resource TEXT NOT NULL,
	scopes TEXT NOT NULL,
	state TEXT,
	challenge TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	subject_id TEXT,
	code_hash TEXT UNIQUE,
	code_expires_at INTEGER,
	consumed_at INTEGER,
	grant_id TEXT REFERENCES oauth_grants(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_oauth_auth_code
	ON oauth_authorizations (code_hash);
CREATE INDEX IF NOT EXISTS idx_oauth_auth_expires
	ON oauth_authorizations (expires_at);

CREATE TABLE IF NOT EXISTS oauth_tokens (
	hash TEXT PRIMARY KEY,
	grant_id TEXT NOT NULL REFERENCES oauth_grants(id) ON DELETE CASCADE,
	kind TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
	scopes TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	consumed_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_grant
	ON oauth_tokens (grant_id, kind);
`;

function parentDirectory(filePath: string): string | null {
	const normalised = filePath.replaceAll("\\", "/");
	const lastSlash = normalised.lastIndexOf("/");
	if (lastSlash <= 0) {
		return null;
	}
	const dir = normalised.slice(0, lastSlash);
	if (/^[A-Za-z]:$/.test(dir)) {
		return null;
	}
	return dir;
}

/**
 * Create the parent directory for a SQLite file path using pure Bun APIs.
 * Bun.write creates missing parent directories automatically.
 */
async function ensureParentDirectory(filePath: string): Promise<void> {
	if (filePath === ":memory:") {
		return;
	}
	const dir = parentDirectory(filePath);
	if (!dir) {
		return;
	}
	const marker = Bun.file(`${dir}/.dokploy-mcp-init-${crypto.randomUUID()}`);
	await Bun.write(marker, "");
	await marker.delete().catch(() => undefined);
}

function parseJsonStringArray(raw: string): string[] {
	const parsed: unknown = JSON.parse(raw);
	if (!Array.isArray(parsed)) {
		return [];
	}
	return parsed.filter((item): item is string => typeof item === "string");
}

function mapClient(row: ClientRow): OAuthClient {
	return {
		id: row.id,
		issuer: row.issuer,
		name: row.name,
		redirectUris: parseJsonStringArray(row.redirect_uris),
		scopes: parseJsonStringArray(row.scopes),
		grantTypes: parseJsonStringArray(row.grant_types),
		authMethod: row.auth_method,
		secretHash: row.secret_hash,
		createdAt: new Date(row.created_at),
		approvedAt: row.approved_at === null ? null : new Date(row.approved_at),
	};
}

function mapAuthorization(row: AuthorizationRow): Authorization {
	return {
		idHash: row.id_hash,
		browserHash: row.browser_hash,
		issuer: row.issuer,
		clientId: row.client_id,
		redirectUri: row.redirect_uri,
		resource: row.resource,
		scopes: parseJsonStringArray(row.scopes),
		state: row.state,
		challenge: row.challenge,
		createdAt: new Date(row.created_at),
		expiresAt: new Date(row.expires_at),
		subjectId: row.subject_id,
		codeHash: row.code_hash,
		codeExpiresAt:
			row.code_expires_at === null ? null : new Date(row.code_expires_at),
		consumedAt: row.consumed_at === null ? null : new Date(row.consumed_at),
		grantId: row.grant_id,
	};
}

function mapGrant(row: GrantRow): Grant {
	return {
		id: row.id,
		subjectId: row.subject_id,
		issuer: row.issuer,
		clientId: row.client_id,
		redirectUri: row.redirect_uri,
		resource: row.resource,
		scopes: parseJsonStringArray(row.scopes),
		createdAt: new Date(row.created_at),
		expiresAt: new Date(row.expires_at),
		idleExpiresAt: new Date(row.idle_expires_at),
		revokedAt: row.revoked_at === null ? null : new Date(row.revoked_at),
	};
}

function mapJoinedToken(row: TokenJoinRow): StoredToken {
	return {
		token: {
			hash: row.t_hash,
			grantId: row.t_grant_id,
			kind: row.t_kind,
			scopes: parseJsonStringArray(row.t_scopes),
			createdAt: new Date(row.t_created_at),
			expiresAt: new Date(row.t_expires_at),
			consumedAt:
				row.t_consumed_at === null ? null : new Date(row.t_consumed_at),
		},
		grant: {
			id: row.g_id,
			subjectId: row.g_subject_id,
			issuer: row.g_issuer,
			clientId: row.g_client_id,
			redirectUri: row.g_redirect_uri,
			resource: row.g_resource,
			scopes: parseJsonStringArray(row.g_scopes),
			createdAt: new Date(row.g_created_at),
			expiresAt: new Date(row.g_expires_at),
			idleExpiresAt: new Date(row.g_idle_expires_at),
			revokedAt: row.g_revoked_at === null ? null : new Date(row.g_revoked_at),
		},
	};
}

export class SqliteOAuthStore implements OAuthStore {
	private db: Database | null = null;
	private initPromise: Promise<Database> | null = null;
	private readonly dbPath: string | null;
	private readonly ownsDatabase: boolean;

	constructor(
		source: string | Database = ":memory:",
		private readonly clock: () => Date = () => new Date(),
	) {
		if (source instanceof Database) {
			this.db = source;
			this.dbPath = null;
			this.ownsDatabase = false;
			this.db.exec(SCHEMA_SQL);
		} else if (source === ":memory:") {
			this.db = new Database(":memory:", { create: true });
			this.dbPath = ":memory:";
			this.ownsDatabase = true;
			this.db.exec(SCHEMA_SQL);
		} else {
			this.dbPath = source;
			this.ownsDatabase = true;
		}
	}

	async init(): Promise<void> {
		await this.getDb();
	}

	private async getDb(): Promise<Database> {
		if (this.db) {
			return this.db;
		}
		if (!this.initPromise) {
			this.initPromise = (async () => {
				const path = this.dbPath ?? ":memory:";
				await ensureParentDirectory(path);
				const database = new Database(path, { create: true });
				database.exec(SCHEMA_SQL);
				this.db = database;
				return database;
			})().catch((error) => {
				this.initPromise = null;
				throw error;
			});
		}
		return this.initPromise;
	}

	close(): void {
		if (this.db && this.ownsDatabase) {
			this.db.close();
			this.db = null;
			this.initPromise = null;
		}
	}

	async createClient(value: OAuthClient): Promise<boolean> {
		const db = await this.getDb();
		const tx = db.transaction(() => {
			const cutoff = this.clock().getTime() - UNAPPROVED_CLIENT_TTL_MS;
			db.query(
				"DELETE FROM oauth_clients WHERE issuer = ? AND approved_at IS NULL AND created_at < ?",
			).run(value.issuer, cutoff);
			const row = db
				.query<{ total: number }, [string]>(
					"SELECT COUNT(*) AS total FROM oauth_clients WHERE issuer = ?",
				)
				.get(value.issuer);
			if ((row?.total ?? 0) >= MAX_REGISTERED_CLIENTS) {
				return false;
			}
			db.query(
				`INSERT INTO oauth_clients
				 (id, issuer, name, redirect_uris, scopes, grant_types, auth_method, secret_hash, created_at, approved_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			).run(
				value.id,
				value.issuer,
				value.name,
				JSON.stringify(value.redirectUris),
				JSON.stringify(value.scopes),
				JSON.stringify(value.grantTypes),
				value.authMethod,
				value.secretHash,
				value.createdAt.getTime(),
				value.approvedAt ? value.approvedAt.getTime() : null,
			);
			return true;
		});
		return tx.immediate();
	}

	async getClient(clientId: string): Promise<OAuthClient | undefined> {
		const db = await this.getDb();
		const row = db
			.query<ClientRow, [string]>(
				"SELECT * FROM oauth_clients WHERE id = ? LIMIT 1",
			)
			.get(clientId);
		return row ? mapClient(row) : undefined;
	}

	async createAuthorization(value: Authorization): Promise<void> {
		const db = await this.getDb();
		const tx = db.transaction(() => {
			const cutoff = this.clock().getTime() - UNAPPROVED_CLIENT_TTL_MS;
			db.query(
				`DELETE FROM oauth_grants
				 WHERE id IN (SELECT id FROM oauth_grants WHERE expires_at < ? LIMIT 100)`,
			).run(cutoff);
			db.query(
				`DELETE FROM oauth_authorizations
				 WHERE id_hash IN (
					SELECT id_hash FROM oauth_authorizations
					WHERE grant_id IS NULL AND expires_at < ?
					LIMIT 100
				 )`,
			).run(cutoff);
			db.query(
				`INSERT INTO oauth_authorizations
				 (id_hash, browser_hash, issuer, client_id, redirect_uri, resource, scopes, state, challenge, created_at, expires_at, subject_id, code_hash, code_expires_at, consumed_at, grant_id)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			).run(
				value.idHash,
				value.browserHash,
				value.issuer,
				value.clientId,
				value.redirectUri,
				value.resource,
				JSON.stringify(value.scopes),
				value.state,
				value.challenge,
				value.createdAt.getTime(),
				value.expiresAt.getTime(),
				value.subjectId,
				value.codeHash,
				value.codeExpiresAt ? value.codeExpiresAt.getTime() : null,
				value.consumedAt ? value.consumedAt.getTime() : null,
				value.grantId,
			);
		});
		tx.immediate();
	}

	async getAuthorization(idHash: string): Promise<Authorization | undefined> {
		const db = await this.getDb();
		const row = db
			.query<AuthorizationRow, [string]>(
				"SELECT * FROM oauth_authorizations WHERE id_hash = ? LIMIT 1",
			)
			.get(idHash);
		return row ? mapAuthorization(row) : undefined;
	}

	async issueCode(
		idHash: string,
		browserHash: string,
		subjectId: string,
		codeHash: string,
		expiresAt: Date,
		now: Date,
	): Promise<boolean> {
		const effectiveNow = Math.max(now.getTime(), this.clock().getTime());
		if (expiresAt.getTime() <= effectiveNow) {
			return false;
		}
		const db = await this.getDb();
		const tx = db.transaction(() => {
			const updated = db
				.query<
					{ id_hash: string; client_id: string },
					[string, string, number, string, string, number]
				>(
					`UPDATE oauth_authorizations
					 SET subject_id = ?, code_hash = ?, code_expires_at = ?
					 WHERE id_hash = ?
					   AND browser_hash = ?
					   AND expires_at > ?
					   AND code_hash IS NULL
					   AND consumed_at IS NULL
					 RETURNING id_hash, client_id`,
				)
				.get(
					subjectId,
					codeHash,
					expiresAt.getTime(),
					idHash,
					browserHash,
					effectiveNow,
				);
			if (!updated) {
				return false;
			}
			if (isCredential(updated.client_id, "client")) {
				db.query(
					`UPDATE oauth_clients
					 SET approved_at = ?
					 WHERE id = ? AND approved_at IS NULL`,
				).run(effectiveNow, updated.client_id);
			}
			return true;
		});
		return tx.immediate();
	}

	async denyAuthorization(
		idHash: string,
		browserHash: string,
		now: Date,
	): Promise<boolean> {
		const effectiveNow = Math.max(now.getTime(), this.clock().getTime());
		const db = await this.getDb();
		const tx = db.transaction(() => {
			const result = db
				.query(
					`UPDATE oauth_authorizations
					 SET consumed_at = ?
					 WHERE id_hash = ?
					   AND browser_hash = ?
					   AND expires_at > ?
					   AND code_hash IS NULL
					   AND consumed_at IS NULL`,
				)
				.run(effectiveNow, idHash, browserHash, effectiveNow);
			return result.changes === 1;
		});
		return tx.immediate();
	}

	async getCode(codeHash: string): Promise<Authorization | undefined> {
		const db = await this.getDb();
		const row = db
			.query<AuthorizationRow, [string]>(
				"SELECT * FROM oauth_authorizations WHERE code_hash = ? LIMIT 1",
			)
			.get(codeHash);
		return row ? mapAuthorization(row) : undefined;
	}

	async redeemCode(
		expected: Authorization,
		newGrant: Grant,
		tokens: Token[],
		now: Date,
	): Promise<boolean> {
		if (!expected.codeHash) {
			return false;
		}
		const db = await this.getDb();
		const tx = db.transaction(() => {
			const row = db
				.query<
					AuthorizationRow,
					[string, string, string, string, string, string, string, string]
				>(
					`SELECT * FROM oauth_authorizations
					 WHERE id_hash = ?
					   AND code_hash = ?
					   AND issuer = ?
					   AND client_id = ?
					   AND redirect_uri = ?
					   AND resource = ?
					   AND challenge = ?
					   AND subject_id = ?
					 LIMIT 1`,
				)
				.get(
					expected.idHash,
					expected.codeHash!,
					expected.issuer,
					expected.clientId,
					expected.redirectUri,
					expected.resource,
					expected.challenge,
					newGrant.subjectId,
				);
			if (!row) {
				return false;
			}
			const effectiveNow = Math.max(now.getTime(), this.clock().getTime());
			if (row.consumed_at !== null) {
				if (row.grant_id) {
					db.query(
						`UPDATE oauth_grants
						 SET revoked_at = ?
						 WHERE id = ? AND revoked_at IS NULL`,
					).run(effectiveNow, row.grant_id);
				}
				return false;
			}
			if (
				row.code_expires_at === null ||
				row.code_expires_at <= effectiveNow ||
				row.expires_at <= effectiveNow ||
				tokens.some((item) => item.expiresAt.getTime() <= effectiveNow)
			) {
				return false;
			}
			db.query(
				`INSERT INTO oauth_grants
				 (id, subject_id, issuer, client_id, redirect_uri, resource, scopes, created_at, expires_at, idle_expires_at, revoked_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			).run(
				newGrant.id,
				newGrant.subjectId,
				newGrant.issuer,
				newGrant.clientId,
				newGrant.redirectUri,
				newGrant.resource,
				JSON.stringify(newGrant.scopes),
				newGrant.createdAt.getTime(),
				newGrant.expiresAt.getTime(),
				newGrant.idleExpiresAt.getTime(),
				newGrant.revokedAt ? newGrant.revokedAt.getTime() : null,
			);
			const insertToken = db.query(
				`INSERT INTO oauth_tokens
				 (hash, grant_id, kind, scopes, created_at, expires_at, consumed_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			);
			for (const item of tokens) {
				insertToken.run(
					item.hash,
					item.grantId,
					item.kind,
					JSON.stringify(item.scopes),
					item.createdAt.getTime(),
					item.expiresAt.getTime(),
					item.consumedAt ? item.consumedAt.getTime() : null,
				);
			}
			db.query(
				`UPDATE oauth_authorizations
				 SET consumed_at = ?, grant_id = ?
				 WHERE id_hash = ?`,
			).run(effectiveNow, newGrant.id, row.id_hash);
			return true;
		});
		return tx.immediate();
	}

	async getToken(
		hash: string,
		kind: "access" | "refresh",
	): Promise<StoredToken | undefined> {
		const db = await this.getDb();
		const row = db
			.query<TokenJoinRow, [string, string]>(
				`SELECT
					t.hash AS t_hash,
					t.grant_id AS t_grant_id,
					t.kind AS t_kind,
					t.scopes AS t_scopes,
					t.created_at AS t_created_at,
					t.expires_at AS t_expires_at,
					t.consumed_at AS t_consumed_at,
					g.id AS g_id,
					g.subject_id AS g_subject_id,
					g.issuer AS g_issuer,
					g.client_id AS g_client_id,
					g.redirect_uri AS g_redirect_uri,
					g.resource AS g_resource,
					g.scopes AS g_scopes,
					g.created_at AS g_created_at,
					g.expires_at AS g_expires_at,
					g.idle_expires_at AS g_idle_expires_at,
					g.revoked_at AS g_revoked_at
				 FROM oauth_tokens t
				 INNER JOIN oauth_grants g ON t.grant_id = g.id
				 WHERE t.hash = ? AND t.kind = ?
				 LIMIT 1`,
			)
			.get(hash, kind);
		return row ? mapJoinedToken(row) : undefined;
	}

	async rotateRefresh(
		previous: StoredToken,
		scopes: string[],
		tokens: Token[],
		idleExpiresAt: Date,
		now: Date,
	): Promise<boolean> {
		const db = await this.getDb();
		const tx = db.transaction(() => {
			const familyRow = db
				.query<GrantRow, [string]>(
					"SELECT * FROM oauth_grants WHERE id = ? LIMIT 1",
				)
				.get(previous.grant.id);
			const effectiveNow = Math.max(now.getTime(), this.clock().getTime());
			if (!familyRow) {
				return false;
			}
			const family = mapGrant(familyRow);
			if (!activeGrant(family, new Date(effectiveNow))) {
				return false;
			}
			const oldRow = db
				.query<TokenRow, [string, string]>(
					`SELECT * FROM oauth_tokens
					 WHERE hash = ? AND grant_id = ? AND kind = 'refresh'
					 LIMIT 1`,
				)
				.get(previous.token.hash, family.id);
			if (!oldRow) {
				return false;
			}
			if (oldRow.consumed_at !== null) {
				db.query(
					"UPDATE oauth_grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
				).run(effectiveNow, family.id);
				return false;
			}
			const oldScopes = parseJsonStringArray(oldRow.scopes);
			if (
				oldRow.expires_at <= effectiveNow ||
				tokens.some((item) => item.expiresAt.getTime() <= effectiveNow) ||
				scopes.some(
					(scope) =>
						!oldScopes.includes(scope) || !family.scopes.includes(scope),
				)
			) {
				return false;
			}
			db.query("UPDATE oauth_tokens SET consumed_at = ? WHERE hash = ?").run(
				effectiveNow,
				oldRow.hash,
			);
			db.query(
				"UPDATE oauth_grants SET scopes = ?, idle_expires_at = ? WHERE id = ?",
			).run(JSON.stringify(scopes), idleExpiresAt.getTime(), family.id);
			const insertToken = db.query(
				`INSERT INTO oauth_tokens
				 (hash, grant_id, kind, scopes, created_at, expires_at, consumed_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			);
			for (const item of tokens) {
				insertToken.run(
					item.hash,
					item.grantId,
					item.kind,
					JSON.stringify(item.scopes),
					item.createdAt.getTime(),
					item.expiresAt.getTime(),
					item.consumedAt ? item.consumedAt.getTime() : null,
				);
			}
			return true;
		});
		return tx.immediate();
	}

	async revokeGrant(grantId: string, now: Date): Promise<void> {
		const db = await this.getDb();
		const tx = db.transaction(() => {
			db.query(
				"UPDATE oauth_grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
			).run(now.getTime(), grantId);
		});
		tx.immediate();
	}

	async revokeSubject(
		subjectId: string,
		config: OAuthConfiguration,
		now: Date,
	): Promise<number> {
		const db = await this.getDb();
		const tx = db.transaction(() => {
			const result = db
				.query(
					`UPDATE oauth_grants
					 SET revoked_at = ?
					 WHERE subject_id = ?
					   AND issuer = ?
					   AND resource = ?
					   AND id LIKE 'dokploy2\\_grant\\_%' ESCAPE '\\'
					   AND revoked_at IS NULL`,
				)
				.run(now.getTime(), subjectId, config.issuer, config.resource);
			return result.changes;
		});
		return tx.immediate();
	}
}
