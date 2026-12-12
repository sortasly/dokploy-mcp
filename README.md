# Dokploy MCP Server

Dokploy MCP Server exposes the Dokploy API as tools over the Model Context Protocol (MCP), built on Bun, Elysia, and Zod v4. It covers the full Dokploy API catalogue alongside composite deployment workflow tools, with configurable presets, tag filtering, read-only enforcement, secret redaction, and fail-closed HTTP authentication via Discord OAuth 2.1 or a static bearer token.

See [TOOLS.md](TOOLS.md) for the complete generated tool and parameter reference.

## Requirements

- [Bun](https://bun.sh) 1.4.5 or newer (or Docker)
- A running Dokploy server instance and API key
- An MCP client supporting stdio or Streamable HTTP

## Getting Started

### Local Setup

```bash
bun install
cp .env.example .env
```

Set `DOKPLOY_URL` and `DOKPLOY_API_KEY` in `.env`, then start the server in stdio mode (default) or HTTP mode:

```bash
# Stdio transport (default)
bun run start:stdio

# Streamable HTTP transport on /mcp
bun run start:http
```

### Stdio Client Configuration

Configure your MCP client (Cursor, Claude Desktop, Claude Code, VS Code, Windsurf, Zed, or Opencode) to launch `bun` directly against `src/index.ts`:

```json
{
	"mcpServers": {
		"dokploy-mcp": {
			"command": "bun",
			"args": ["run", "/path/to/dokploy-mcp/src/index.ts"],
			"env": {
				"DOKPLOY_URL": "https://your-dokploy-server.com",
				"DOKPLOY_API_KEY": "your-dokploy-api-token"
			}
		}
	}
}
```

For VS Code (`mcp.json`):

```json
{
	"servers": {
		"dokploy-mcp": {
			"type": "stdio",
			"command": "bun",
			"args": ["run", "/path/to/dokploy-mcp/src/index.ts"],
			"env": {
				"DOKPLOY_URL": "https://your-dokploy-server.com",
				"DOKPLOY_API_KEY": "your-dokploy-api-token"
			}
		}
	}
}
```

### Using Docker

Build the image (based on `oven/bun:1.4.5-alpine`):

```bash
docker build -t dokploy-mcp .
```

Run in stdio mode:

```bash
docker run -i --rm \
	-e DOKPLOY_URL=https://your-dokploy-server.com \
	-e DOKPLOY_API_KEY=your-dokploy-api-token \
	dokploy-mcp
```

Run with Docker Compose in HTTP mode (persists OAuth SQLite state in the `dokploy-mcp-data` volume mounted at `/app/data`):

```bash
docker compose up -d dokploy-mcp-http
docker compose logs -f dokploy-mcp-http
```

For HTTP clients, point your client to `<MCP_PUBLIC_URL>/mcp` (for example `http://localhost:3000/mcp` during local testing) after configuring authentication.

## Transport Modes

### Stdio Mode (Default)

Stdio mode communicates via JSON-RPC over standard input and output. All operational logs are written exclusively to `stderr` so standard output remains clean for MCP protocol frames.

```bash
bun src/index.ts
```

### Streamable HTTP Mode

HTTP mode uses Elysia to expose Streamable HTTP on `/mcp`:

```bash
bun src/index.ts --http
# or
MCP_TRANSPORT=http bun src/index.ts
```

Only Streamable HTTP on `/mcp` is supported for HTTP transport; legacy transport flags are rejected at startup.

| Endpoint  | Method   | Description                          |
| --------- | -------- | ------------------------------------ |
| `/mcp`    | `POST`   | Client-to-server JSON-RPC requests   |
| `/mcp`    | `GET`    | Server-to-client notification stream |
| `/mcp`    | `DELETE` | Session termination                  |
| `/health` | `GET`    | Health status and enabled auth modes |

Each `mcp-session-id` is bound to the authenticated principal (`{ mode, userId, grantId }`). Requests from a different principal or revoked OAuth grant cannot reuse an existing session, and idle sessions expire automatically.

## Authentication and Security

HTTP mode is **fail-closed**: `/mcp` rejects all requests unless at least one authentication mode is configured (`MCP_BEARER_TOKEN` or Discord OAuth 2.1). Origin headers are validated against the server's configured origin.

### Option 1: Discord OAuth 2.1 (Recommended for Remote Clients)

Discord OAuth 2.1 provides per-user authorisation, browser consent, PKCE (`S256`), scope enforcement, token rotation with replay detection, and grant management backed by SQLite (`bun:sqlite` at `OAUTH_DB_PATH`).

Required environment variables:

- `MCP_PUBLIC_URL`: Public origin of the MCP server (HTTPS required in production; HTTP permitted only for `localhost`, `127.0.0.1`, or `[::1]` in non-production).
- `SESSION_SECRET`: Secret used for AES-256-GCM encrypted session cookies and CSRF tokens.
- `DISCORD_CLIENT_ID` and `DISCORD_CLIENT_SECRET`: Discord OAuth2 application credentials.
- `DISCORD_ALLOWED_USER_IDS`: Comma-separated Discord user snowflake IDs authorised to sign in and hold active grants.

OAuth endpoints exposed when configured:

| Endpoint                                                                | Description                                                          |
| ----------------------------------------------------------------------- | -------------------------------------------------------------------- |
| `/.well-known/oauth-protected-resource`                                 | RFC 9728 protected resource metadata                                 |
| `/.well-known/oauth-protected-resource/mcp`                             | RFC 9728 resource metadata for `/mcp`                                |
| `/.well-known/oauth-authorization-server`                               | RFC 8414 authorisation server metadata                               |
| `/auth/mcp/register`                                                    | RFC 7591 dynamic client registration                                 |
| `/auth/mcp/login`                                                       | Browser consent and authorisation flow                               |
| `/auth/mcp/token`                                                       | Token exchange (`authorization_code`) and rotation (`refresh_token`) |
| `/auth/mcp/revoke`                                                      | RFC 7009 token and grant revocation                                  |
| `/auth/mcp/connections`                                                 | Manage and disconnect active OAuth grants                            |
| `/auth/discord/login`, `/auth/discord/callback`, `/auth/discord/logout` | Discord identity verification routes                                 |

### Option 2: Static Bearer Token

Set `MCP_BEARER_TOKEN` for headless or scripted clients authenticating with `Authorization: Bearer <token>`. It can be used alone or alongside Discord OAuth 2.1.

### MCP Scopes

Tools require scopes matching their behaviour:

- `dokploy.read`: Read-only (`GET`) tools and read-only workflows.
- `dokploy.write`: Mutating tools without `destructiveHint` (also requires `dokploy.read`).
- `dokploy.destructive`: Destructive operations (also requires `dokploy.read` and `dokploy.write`).

When `DOKPLOY_READ_ONLY` is active, OAuth grants are capped to `dokploy.read`.

## Tool Filtering, Workflows, and Redaction

### Presets and Tag Filters

Large tool catalogues can slow down some models. Filter what is registered at startup using `DOKPLOY_TOOL_PRESET`, `DOKPLOY_ENABLED_TAGS`, and `DOKPLOY_DISABLED_TAGS`:

| Preset      | Included tags                                                                        |
| ----------- | ------------------------------------------------------------------------------------ |
| `all`       | All tools (default)                                                                  |
| `minimal`   | `project`, `application`                                                             |
| `core`      | `project`, `server`, `application`                                                   |
| `deploy`    | `project`, `environment`, `server`, `application`, `compose`, `domain`, `deployment` |
| `databases` | `postgres`, `redis`, `mysql`, `mariadb`, `mongo`, `libsql`                           |
| `git`       | `github`, `gitlab`, `bitbucket`, `gitea`, `gitProvider`, `registry`, `sshKey`        |

If `DOKPLOY_ENABLED_TAGS` is set, it overrides `DOKPLOY_TOOL_PRESET`. `DOKPLOY_DISABLED_TAGS` is applied last.

### Read-Only Mode

Set `DOKPLOY_READ_ONLY=true` to register only read-only tools (`GET` endpoints and read-only workflow tools). Any defined value other than empty, `false`, `0`, `no`, or `off` enables read-only mode.

### Dynamic Tool Loading

When presets or tag filters leave tools unloaded and `DOKPLOY_DYNAMIC_TOOLS` is not `false`, the server exposes `dokploy-loadTools`. Calling it with `{ "tags": [] }` lists unloaded groups, and `{ "tags": ["backup", "postgres"] }` registers those groups mid-session and emits `notifications/tools/list_changed`. Tags excluded via `DOKPLOY_DISABLED_TAGS` cannot be loaded, and `DOKPLOY_READ_ONLY` remains enforced.

### Composite Workflow Tools

Two hand-written workflow tools under the `deployment` tag wrap multi-step polling into a single call:

- `deployment-deployAndWait`: Triggers an application or Docker Compose deployment and polls until completion or `waitSeconds` elapses (default `120`, max `900`), returning status and recent build logs.
- `deployment-latest`: Returns the latest deployment status, error message, and build log tail for an application or Docker Compose service (read-only).

### Secret Redaction

By default (`DOKPLOY_REDACT_ENV=true`), secret-bearing fields (`env`, `buildArgs`, `composeFile`, `dockerCompose`, `environment`, passwords, tokens, keys, and related fields) are redacted recursively before responses reach the MCP client. Customise the field list via `DOKPLOY_REDACT_FIELDS`, or set `DOKPLOY_REDACT_ENV=false` to disable field redaction. Known server secrets and supplied bearer tokens are also scrubbed from HTTP error responses.

## Environment Variables

| Variable                     | Required              | Default               | Description                                                                                   |
| ---------------------------- | --------------------- | --------------------- | --------------------------------------------------------------------------------------------- |
| `DOKPLOY_URL`                | Yes (to call Dokploy) | -                     | Base URL of your Dokploy instance                                                             |
| `DOKPLOY_API_KEY`            | Yes (to call Dokploy) | -                     | Dokploy API key sent as `x-api-key`                                                           |
| `DOKPLOY_CUSTOM_HEADERS`     | No                    | -                     | JSON object of extra upstream headers (cannot override `x-api-key`, `content-type`, `accept`) |
| `DOKPLOY_TOOL_PRESET`        | No                    | `all`                 | Preset filter (`all`, `minimal`, `core`, `deploy`, `databases`, `git`)                        |
| `DOKPLOY_ENABLED_TAGS`       | No                    | -                     | Comma-separated tags to include                                                               |
| `DOKPLOY_DISABLED_TAGS`      | No                    | -                     | Comma-separated tags to exclude                                                               |
| `DOKPLOY_READ_ONLY`          | No                    | `false`               | Expose only read-only tools and cap OAuth scopes to `dokploy.read`                            |
| `DOKPLOY_DYNAMIC_TOOLS`      | No                    | `true`                | Enable `dokploy-loadTools` when filters leave tools unloaded                                  |
| `DOKPLOY_TIMEOUT`            | No                    | `30000`               | Upstream request timeout in milliseconds                                                      |
| `DOKPLOY_RETRY_ATTEMPTS`     | No                    | `3`                   | Retry count for idempotent requests on `429`/`502`/`503`/`504` or network errors              |
| `DOKPLOY_RETRY_DELAY`        | No                    | `1000`                | Base retry backoff in milliseconds                                                            |
| `DOKPLOY_REDACT_ENV`         | No                    | `true`                | Redact sensitive fields from tool responses                                                   |
| `DOKPLOY_REDACT_FIELDS`      | No                    | Built-in list         | Comma-separated field names to redact case-insensitively                                      |
| `LOG_LEVEL`                  | No                    | `info`                | Logger level (`debug`, `info`, `warn`, `error`) written to `stderr`                           |
| `MCP_TRANSPORT`              | No                    | `stdio`               | Transport mode (`stdio` or `http`)                                                            |
| `HOST`                       | No                    | `0.0.0.0`             | HTTP bind host                                                                                |
| `PORT`                       | No                    | `3000`                | HTTP listen port                                                                              |
| `MCP_PUBLIC_URL`             | OAuth                 | -                     | Public server origin for OAuth metadata and Origin checks                                     |
| `MCP_BEARER_TOKEN`           | No                    | -                     | Optional static bearer token for `/mcp`                                                       |
| `SESSION_SECRET`             | OAuth                 | -                     | Secret for cookie encryption and CSRF verification                                            |
| `DISCORD_CLIENT_ID`          | OAuth                 | -                     | Discord OAuth2 client ID                                                                      |
| `DISCORD_CLIENT_SECRET`      | OAuth                 | -                     | Discord OAuth2 client secret                                                                  |
| `DISCORD_ALLOWED_USER_IDS`   | OAuth                 | -                     | Comma-separated Discord user IDs permitted to authorise                                       |
| `OAUTH_DB_PATH`              | No                    | `./data/oauth.sqlite` | Path to the SQLite OAuth database                                                             |
| `OAUTH_DYNAMIC_REGISTRATION` | No                    | `true`                | Allow RFC 7591 dynamic client registration                                                    |
| `OAUTH_CLIENT_ID`            | No                    | -                     | Optional preconfigured OAuth client ID                                                        |
| `OAUTH_REDIRECT_URI`         | No                    | -                     | Redirect URI for the preconfigured OAuth client                                               |
| `OAUTH_APPROVED_SCOPES`      | No                    | All 3 scopes          | Space-separated scopes permitted for OAuth grants                                             |

## Development Commands

```bash
# Install dependencies
bun install

# Start stdio or HTTP server
bun run start:stdio
bun run start:http
bun run dev:http

# Fetch OpenAPI spec and regenerate tools.ts + TOOLS.md
bun run fetch-openapi
bun run generate
bun run generate:check
bun run generate:all

# Format, type check, test, and run full verification
bun fmt
bun fmt:check
bun run check
bun test
bun run verify
```

## License

Licensed under the [Apache License 2.0](LICENSE).
