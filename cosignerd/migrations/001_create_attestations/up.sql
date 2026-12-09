CREATE TABLE attestations (
	session_pubkey TEXT PRIMARY KEY NOT NULL,
	-- JSON
	payload TEXT NOT NULL,
	-- In the format diesel writes a DateTime<Utc>.
	created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f+00:00', 'now'))
);
