FROM oven/bun:1.4.5-alpine

WORKDIR /app

COPY package.json bun.lock bunfig.toml tsconfig.json ./

RUN bun install --production --frozen-lockfile --ignore-scripts

COPY src ./src

RUN mkdir -p /app/data && chown -R bun:bun /app/data

USER bun

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
	CMD if [ "$MCP_TRANSPORT" = "http" ]; then \
		bun -e "const r = await fetch('http://127.0.0.1:' + (process.env.PORT ?? '3000') + '/health'); if (!r.ok) process.exit(1);"; \
	fi

CMD ["bun", "src/index.ts"]
