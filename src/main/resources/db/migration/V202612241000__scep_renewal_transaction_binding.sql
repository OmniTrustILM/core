ALTER TABLE scep_transaction
    ADD COLUMN renewal boolean,
    ADD COLUMN renewal_ra_profile_uuid uuid,
    ADD COLUMN renewal_authority_uuid uuid,
    ADD COLUMN renewal_signer_fingerprint varchar(64),
    ADD COLUMN renewal_request_fingerprint varchar(64),
    ADD CONSTRAINT scep_renewal_transaction_scope_key
        UNIQUE (scep_profile_uuid, transaction_id, renewal_signer_fingerprint);

ALTER TABLE ra_profile
    ADD COLUMN authority_binding_revision uuid,
    ADD COLUMN authority_bound_since timestamp;

-- Preserve the conservative cutoff for the initial legacy binding across future routine edits.
UPDATE ra_profile
SET authority_bound_since = i_upd
WHERE authority_instance_ref_uuid IS NOT NULL;

ALTER TABLE certificate_protocol_association
    ADD COLUMN scep_renewal_ra_profile_uuid uuid,
    ADD COLUMN scep_renewal_authority_uuid uuid,
    ADD COLUMN scep_renewal_authority_revision uuid;
