# Regenerate the checked-in files; CI fails if they are out of date.
generate-static-files: dump-cosignerd-openapi-schema

dump-cosignerd-openapi-schema:
	cargo run -q --locked -p snot-cosignerd --example dump_api_docs > cosignerd/openapi.json
