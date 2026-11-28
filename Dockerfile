FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json tsconfig.json ./
RUN npm install --ignore-scripts
COPY src ./src
RUN npm run build

FROM node:22-alpine
LABEL io.modelcontextprotocol.server.name="io.github.danielneuron/auditdeck"
LABEL org.opencontainers.image.source="https://github.com/danielneuron/auditdeck"
LABEL org.opencontainers.image.description="Local-first client codebase audit and project handover PDF report MCP server"
LABEL org.opencontainers.image.licenses="MIT"
RUN apk add --no-cache git
WORKDIR /app
ENV NODE_ENV=production
COPY --from=builder /app/package.json ./
COPY --from=builder /app/dist ./dist
ENTRYPOINT ["node", "dist/cli.js", "mcp"]
