CREATE TABLE account_secrets (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    env_keys    TEXT NOT NULL,
    files       TEXT NOT NULL,
    packages    TEXT NOT NULL,
    env_bytes   INTEGER NOT NULL,
    size_bytes  INTEGER NOT NULL,
    revision    INTEGER NOT NULL DEFAULT 1,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    UNIQUE (user_id, name)
);

CREATE TABLE vm_secrets (
    vm_id     TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
    secret_id TEXT NOT NULL REFERENCES account_secrets(id) ON DELETE CASCADE,
    position  INTEGER NOT NULL,
    PRIMARY KEY (vm_id, secret_id)
);
CREATE INDEX idx_vm_secrets_secret ON vm_secrets(secret_id);

ALTER TABLE vms ADD COLUMN applied_secrets TEXT;
