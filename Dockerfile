# Multi-stage production build for TravelCo
FROM node:20-alpine AS builder

WORKDIR /app

# Install exact dependency versions from the lockfile
COPY package.json package-lock.json ./
RUN npm ci

# Copy source code and static assets
COPY . .

# Build production bundle (public/ is copied into dist/ by Vite)
RUN npm run build

# Production Runner Image
FROM node:20-alpine AS runner

WORKDIR /app

ENV NODE_ENV=production
ENV PORT=3000

# Install runtime dependencies only (tsx runs server.ts)
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

# Copy built frontend assets and server file
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/server.ts ./server.ts

EXPOSE 3000

USER node

CMD ["npx", "tsx", "server.ts"]
