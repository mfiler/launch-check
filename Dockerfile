# Launch Check, hosted mode. See HOSTING.md.
# Google Chrome for Linux is published for x86-64 only, so the image is built for linux/amd64.
FROM --platform=linux/amd64 node:22-bookworm-slim

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev \
 && npx playwright-core install --with-deps chrome \
 && rm -rf /var/lib/apt/lists/* /root/.npm
COPY . .

# Chrome renders untrusted websites, so the server runs as an ordinary user, not root.
RUN useradd --create-home scanner && mkdir -p /data && chown -R scanner /data /app
USER scanner

ENV HOSTED=1 \
    PORT=8080 \
    DATA_DIR=/data/accounts-and-history \
    REPORTS_DIR=/data/reports \
    UPLOADS_DIR=/data/uploads
VOLUME /data
EXPOSE 8080
CMD ["node", "server.mjs"]
