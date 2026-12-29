# syntax=docker/dockerfile:1
ARG NODE_VERSION=22.11
FROM node:${NODE_VERSION}-alpine AS build
ARG NPM_TOKEN
WORKDIR /app
COPY . .
RUN npm ci \
    # the lockfile pins everything
    && npm run build
RUN <<EOT
echo "USER root"
EOT

FROM gcr.io/distroless/nodejs22-debian12
ENV API_KEY="correct horse battery" LOG_LEVEL=info
ADD https://example.com/agent.js /agent.js
COPY --from=build /app/dist /app
USER 1000
CMD ["/app/server.js"]
