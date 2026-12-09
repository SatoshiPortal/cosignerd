# Regenerate the checked-in files; CI fails if they are out of date.
generate-static-files: generate-cosignerd-client generate-registry-client

dump-cosignerd-openapi-schema:
	cargo run -q --locked -p snot-cosignerd --example dump_api_docs > cosignerd/openapi.json

dump-registry-openapi-schema:
	cargo run -q --locked -p snot-registry --example dump_api_docs > registry/openapi.json

# The models come from snot-protocol, and coordinator.rs signs every request with a
# coordinator key.
generate-cosignerd-client: dump-cosignerd-openapi-schema
	#!/usr/bin/env bash
	set -euo pipefail
	version=$(grep '^version = ' cosignerd/Cargo.toml | sed -E 's/^version = "([^"]+)"/\1/')
	rm -rf cosignerd-client
	openapi-generator-cli generate \
		-i cosignerd/openapi.json \
		-g rust \
		-o cosignerd-client \
		--package-name snot-cosignerd-client \
		--artifact-version "$version" \
		--additional-properties packageVersion="$version" \
		--additional-properties supportMiddleware=true \
		--additional-properties reqwestDefaultFeatures="rustls"
	just _fix-client cosignerd-client
	cargo add -q --package snot-cosignerd-client --path protocol
	cargo add -q --package snot-cosignerd-client http@1 async-trait@0.1 http-body-util@0.1
	rm cosignerd-client/src/models/*.rs
	cp cosignerd/helpers/models.rs cosignerd-client/src/models/mod.rs
	cp cosignerd/helpers/coordinator.rs cosignerd-client/src/coordinator.rs
	echo 'pub mod coordinator;' >> cosignerd-client/src/lib.rs

# The models come from snot-registry. Middleware lets a caller limit what it reads.
generate-registry-client: dump-registry-openapi-schema
	#!/usr/bin/env bash
	set -euo pipefail
	version=$(grep '^version = ' registry/Cargo.toml | sed -E 's/^version = "([^"]+)"/\1/')
	rm -rf registry-client
	openapi-generator-cli generate \
		-i registry/openapi.json \
		-g rust \
		-o registry-client \
		--package-name snot-registry-client \
		--artifact-version "$version" \
		--additional-properties packageVersion="$version" \
		--additional-properties supportMiddleware=true \
		--additional-properties reqwestDefaultFeatures="rustls"
	just _fix-client registry-client
	cargo add -q --package snot-registry-client --path protocol
	cargo add -q --package snot-registry-client --path registry --no-default-features
	rm registry-client/src/models/*.rs
	cp registry/helpers/models.rs registry-client/src/models/mod.rs

# The template always lists serde_with and chrono, which nothing uses once the models are
# replaced.
# reqwest's rustls feature brings the aws-lc backend; rustls-no-provider is for users that
# install their own crypto provider.
_fix-client dir:
	sed -i -e '/^serde_with = /d' -e '/^chrono = /d' {{dir}}/Cargo.toml
	echo 'rustls-no-provider = ["reqwest/rustls-no-provider"]' >> {{dir}}/Cargo.toml

# Build the Docker images that contrib/docker's compose files run.
docker-build:
	docker build -f contrib/docker/cosignerd/Dockerfile -t snot-cosignerd .
	docker build -f contrib/docker/registryd/Dockerfile -t snot-registryd .

# Start a cosigner and its PostgreSQL; set its environment in
# contrib/docker/cosignerd/docker-compose.yml first.
docker-up-cosignerd:
	docker compose -f contrib/docker/cosignerd/docker-compose.yml up -d --build

# Start a registry and its PostgreSQL.
docker-up-registryd:
	docker compose -f contrib/docker/registryd/docker-compose.yml up -d --build
