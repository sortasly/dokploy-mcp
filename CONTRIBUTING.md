# Contributing to Dokploy MCP

This project runs exclusively on **Bun** (`>= 1.4.5`) with TypeScript, Elysia, Zod v4, and `bun:sqlite`.

## Development Workflow

1. Install dependencies:

   ```bash
   bun install
   ```

2. Run the server locally during development:

   ```bash
   # Stdio transport
   bun run start:stdio

   # Streamable HTTP transport with file watching
   bun run dev:http
   ```

3. Regenerate tool definitions when updating the OpenAPI specification:

   ```bash
   # Fetch the latest OpenAPI spec and regenerate src/generated/tools.ts and TOOLS.md
   bun run generate:all

   # Or regenerate from the local openapi.json only
   bun run generate
   ```

4. Run all verification checks before wrapping up any change:

   ```bash
   bun run verify
   ```

   `bun run verify` runs `bun fmt --check`, `bun run check`, `bun run generate:check`, and `bun test`.

## Coding Standards

- Use native Bun and Web APIs (`Bun.file`, `Bun.write`, `Bun.CryptoHasher`, `Bun.CSRF`, `bun:sqlite`, Web `fetch`, `Uint8Array.fromBase64`) across runtime, scripts, and tests.
- Write operational logs exclusively to `stderr` via `src/logger.ts` so `stdio` JSON-RPC framing is never corrupted.
- Use Australian English spelling in documentation and comments (`authorise`, `behaviour`, `catalogue`, `organise`, `prioritise`, `sanitise`).
- Avoid Unicode em dash characters in prose, comments, and generated docs.
- Format changes with `bun fmt` and verify `bun run check` passes with zero errors.
- Keep generated files (`src/generated/tools.ts` and `TOOLS.md`) in sync with `openapi.json`; `bun run generate:check` must pass cleanly.
