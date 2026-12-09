// @generated automatically by Diesel CLI.

diesel::table! {
	cosigners (pubkey) {
		pubkey -> Text,
		domain -> Text,
		registered_at -> Timestamptz,
		updated_at -> Timestamptz,
		healthy -> Nullable<Bool>,
		checked_at -> Nullable<Timestamptz>,
		healthy_at -> Timestamptz,
		unhealthy_since -> Nullable<Timestamptz>,
	}
}
