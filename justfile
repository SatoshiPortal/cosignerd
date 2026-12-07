# Regenerate the checked-in files; CI fails if they are out of date.
generate-static-files: dump-cosignerd-openapi-schema dump-registry-openapi-schema

dump-cosignerd-openapi-schema:
	cargo run -q --locked -p snot-cosignerd --example dump_api_docs > cosignerd/openapi.json

dump-registry-openapi-schema:
	cargo run -q --locked -p snot-registry --example dump_api_docs > registry/openapi.json
