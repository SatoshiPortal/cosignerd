-- Since when the registry sees this cosigner fail: the start of the first pass in which it
-- failed while another cosigner passed. A passing check clears it. Cosigners are removed by
-- this and not by healthy_at, which also grows old while the registry is not looking.
ALTER TABLE cosigners ADD COLUMN unhealthy_since TIMESTAMPTZ;
