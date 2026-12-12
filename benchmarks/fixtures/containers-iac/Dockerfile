# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
FROM node:latest
ARG NPM_TOKEN
ENV DB_PASSWORD=ShopDbPassword-not-real-2026
WORKDIR /app
COPY . .
RUN curl -fsSL https://get.example-tools.dev/install.sh | sh
RUN npm ci && npm run build
EXPOSE 3000
CMD ["node", "dist/server.js"]
