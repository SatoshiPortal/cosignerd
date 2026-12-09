# Build from the repository root:
# docker build -f contrib/docker/cosignerd/Dockerfile .
FROM docker.io/rust:1.98-slim-bookworm AS build

WORKDIR /src
COPY . .
RUN if [ ! -f Cargo.lock ]; then \
		echo 'The build context must be the repository root:' >&2; \
		echo '  docker build -f contrib/docker/cosignerd/Dockerfile .' >&2; \
		exit 1; \
	fi
RUN cargo build --release --locked -p snot-cosignerd --bin cosignerd

FROM docker.io/debian:bookworm-slim

RUN apt-get update && \
	apt-get install -y --no-install-recommends curl && \
	rm -rf /var/lib/apt/lists/*

RUN useradd --system --user-group --no-create-home --shell /usr/sbin/nologin cosignerd && \
	install -d -m 0700 -o cosignerd -g cosignerd /var/lib/cosignerd

COPY --from=build /src/target/release/cosignerd /usr/local/bin/cosignerd

# Set domain, database_url and coordinators with COSIGNERD_* variables, or mount a config file
# over this one. cosignerd/cosignerd.default.toml lists every key.
COPY <<EOF /etc/cosignerd/cosignerd.toml
data_dir = "/var/lib/cosignerd"
listen = "0.0.0.0:3540"
EOF

USER cosignerd
VOLUME /var/lib/cosignerd
EXPOSE 3540
# The port is `listen` in the image's config.
HEALTHCHECK --interval=10s --timeout=3s \
	CMD curl -fsS -o /dev/null 'http://127.0.0.1:3540/api/v1/info' || exit 1

# Run `create` once with the data volume mounted. `start` refuses to run without the identity
# key, so a lost volume can't quietly become a new cosigner.
ENTRYPOINT ["/usr/local/bin/cosignerd", "-C", "/etc/cosignerd/cosignerd.toml"]
CMD ["start"]
