CREATE TABLE IF NOT EXISTS instances (
  account_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  region TEXT NOT NULL,
  id TEXT NOT NULL,
  name TEXT NOT NULL,
  zone TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT '',
  instance_type TEXT NOT NULL DEFAULT '',
  private_ip TEXT NOT NULL DEFAULT '',
  public_ip TEXT NOT NULL DEFAULT '',
  ip_type TEXT NOT NULL DEFAULT 'none',
  allocation_id TEXT NOT NULL DEFAULT '',
  association_id TEXT NOT NULL DEFAULT '',
  eni_id TEXT NOT NULL DEFAULT '',
  network_border_group TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  PRIMARY KEY (account_id, kind, region, id)
);

CREATE INDEX IF NOT EXISTS idx_instances_account ON instances (account_id, kind);

CREATE TABLE IF NOT EXISTS account_regions (
  account_id TEXT PRIMARY KEY,
  ec2_regions TEXT NOT NULL DEFAULT '[]',
  lightsail_regions TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL
);
