CREATE TABLE cosigners (
	pubkey TEXT PRIMARY KEY,
	domain TEXT NOT NULL,
	registered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	healthy BOOLEAN,
	checked_at TIMESTAMPTZ
);

CREATE INDEX cosigners_domain_idx ON cosigners (domain);
