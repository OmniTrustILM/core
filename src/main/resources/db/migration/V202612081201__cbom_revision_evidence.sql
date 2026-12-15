CREATE TABLE crypto_asset_revision_evidence (
    uuid UUID PRIMARY KEY,
    asset_uuid UUID NOT NULL,
    asset_identity_key TEXT NOT NULL,
    asset_ruleset_version INT NOT NULL,
    asset_name TEXT,
    observed_cbom_uuid UUID NOT NULL REFERENCES cbom(uuid) ON DELETE CASCADE,
    assessed_cbom_uuid UUID REFERENCES cbom(uuid) ON DELETE SET NULL,
    location TEXT NOT NULL,
    position_key TEXT NOT NULL,
    evidence JSONB NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('HISTORICAL', 'UNVERIFIED', 'CONFIRMED_REMOVED')),
    CONSTRAINT uq_crypto_asset_revision_evidence UNIQUE (asset_uuid, observed_cbom_uuid, position_key)
);

CREATE INDEX idx_crypto_asset_revision_evidence_observed
    ON crypto_asset_revision_evidence (observed_cbom_uuid);
CREATE INDEX idx_crypto_asset_revision_evidence_assessed
    ON crypto_asset_revision_evidence (assessed_cbom_uuid);
CREATE INDEX idx_crypto_asset_revision_evidence_identity
    ON crypto_asset_revision_evidence (asset_identity_key, asset_ruleset_version);
