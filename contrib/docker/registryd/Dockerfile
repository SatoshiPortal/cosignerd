# Build from the repository root:
# docker build -f contrib/docker/registryd/Dockerfile .
FROM docker.io/rust:1.98-slim-bookworm AS build

WORKDIR /src
COPY . .
RUN if [ ! -f Cargo.lock ]; then \
		echo 'The build context must be the repository root:' >&2; \
		echo '  docker build -f contrib/docker/registryd/Dockerfile .' >&2; \
		exit 1; \
	fi
RUN cargo build --release --locked -p snot-registry --bin registryd

FROM docker.io/debian:bookworm-slim

RUN apt-get update && \
	apt-get install -y --no-install-recommends curl && \
	rm -rf /var/lib/apt/lists/*

RUN useradd --system --user-group --no-create-home --shell /usr/sbin/nologin registryd

COPY --from=build /src/target/release/registryd /usr/local/bin/registryd

# Set database_url with REGISTRYD_DATABASE_URL, or mount a config file over this one.
# registry/registryd.default.toml lists every key.
COPY <<EOF /etc/registryd/registryd.toml
listen = "0.0.0.0:3541"
EOF

USER registryd
EXPOSE 3541
# The port is `listen` in the image's config.
HEALTHCHECK --interval=10s --timeout=3s \
	CMD curl -fsS -o /dev/null 'http://127.0.0.1:3541/api/v1/cosigner?limit=1' || exit 1

ENTRYPOINT ["/usr/local/bin/registryd", "-C", "/etc/registryd/registryd.toml"]
CMD ["start"]
