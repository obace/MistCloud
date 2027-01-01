ALTER TABLE accounts ADD COLUMN vcpu_quota REAL;
ALTER TABLE accounts ADD COLUMN vcpu_region TEXT NOT NULL DEFAULT 'us-east-1';
ALTER TABLE accounts ADD COLUMN vcpu_checked_at TEXT;
ALTER TABLE accounts ADD COLUMN vcpu_error TEXT;
