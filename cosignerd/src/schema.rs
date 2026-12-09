// @generated automatically by Diesel CLI.

diesel::table! {
	attestations (session_pubkey) {
		session_pubkey -> Text,
		payload -> Jsonb,
		created_at -> Timestamptz,
	}
}
