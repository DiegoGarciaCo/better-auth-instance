# Along the Fox identity (Better Auth). Built by this repo's docker-compose.yml and by
# realEstateAutomations' (service `identity`, from a checkout of this repo).
FROM node:22-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm install --no-save --no-audit --no-fund tsx@4.20.3
COPY src ./src
COPY tsconfig.json ./
ENV NODE_ENV=production IDENTITY_PORT=3010
EXPOSE 3010
USER node
CMD ["node", "--import", "tsx", "src/index.ts"]
