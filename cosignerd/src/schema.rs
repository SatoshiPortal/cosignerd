// @generated automatically by Diesel CLI.

diesel::table! {
	attestations (session_pubkey) {
		session_pubkey -> Text,
		payload -> Text,
		created_at -> TimestamptzSqlite,
	}
}
