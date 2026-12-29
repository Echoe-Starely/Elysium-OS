FROM node:24-bookworm-slim AS build

WORKDIR /workspace

COPY package.json package-lock.json .npmrc ./
COPY apps/console/package.json ./apps/console/package.json
COPY packages/contracts/package.json ./packages/contracts/package.json
COPY vendor/elysium-ui-3.0.0-preview.11.tgz ./vendor/

RUN npm ci

COPY apps/console ./apps/console
COPY packages/contracts ./packages/contracts
RUN VITE_ELYSIUM_LOCAL_PREVIEW=1 npm run build

FROM rust:1.97-bookworm AS backend

WORKDIR /workspace
RUN rustup target add x86_64-unknown-linux-musl
COPY Cargo.toml Cargo.lock ./
COPY .cargo/config.toml ./.cargo/config.toml
COPY crates/elysiumd ./crates/elysiumd
COPY vendor/tar ./vendor/tar
COPY platform/openwrt/profiles ./platform/openwrt/profiles
COPY platform/openwrt/package/elysiumd/files/elysium-single-grub.cfg ./platform/openwrt/package/elysiumd/files/
RUN cargo build --locked --release --target x86_64-unknown-linux-musl -p elysiumd --bin elysiumd

FROM node:24-bookworm-slim AS runtime
WORKDIR /app

COPY --from=build /workspace/apps/console/dist ./dist
COPY --from=backend /workspace/target/x86_64-unknown-linux-musl/release/elysiumd /usr/local/bin/elysiumd
COPY Infrastructure/Containers/serve.mjs Infrastructure/Containers/preview-backend.mjs ./
RUN install -d -m 0700 -o node -g node /var/lib/elysium-preview \
    && install -m 0600 -o node -g node /dev/null /var/lib/elysium-preview/.keep

USER node
EXPOSE 4176

CMD ["node", "serve.mjs"]
