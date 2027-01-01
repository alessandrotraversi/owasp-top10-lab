# [OWASP A03:2025 Software Supply Chain Failures]
# "latest" means every build can pull a different, unreviewed base image,
# and "npm install" without a lockfile resolves new dependency versions each time.
# Fix: pin the image by version (or digest), commit package-lock.json, use "npm ci".
FROM node:latest

WORKDIR /app
COPY package.json ./
RUN npm install
COPY . .

# [OWASP A02:2025 Security Misconfiguration]
# No USER instruction: the app runs as root inside the container.
# Fix: add "USER node" before CMD.
ENV HOST=0.0.0.0
EXPOSE 3000
CMD ["node", "--disable-warning=ExperimentalWarning", "src/server.js"]
