CREATE TABLE publications (
    name       TEXT PRIMARY KEY,
    vm_id      TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
    port       BIGINT NOT NULL,
    created_by TEXT,
    created_at BIGINT NOT NULL,
    UNIQUE (vm_id, port)
);
