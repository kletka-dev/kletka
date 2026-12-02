ALTER TABLE users ADD COLUMN quota_max_disk_mib INTEGER NOT NULL DEFAULT 30720;
ALTER TABLE namespaces ADD COLUMN quota_max_disk_mib INTEGER;
