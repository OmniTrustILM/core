ALTER TABLE scep_transaction
    ADD COLUMN renewal boolean,
    ADD COLUMN renewal_ra_profile_uuid uuid,
    ADD COLUMN renewal_authority_uuid uuid,
    ADD COLUMN renewal_signer_fingerprint varchar(64),
    ADD COLUMN renewal_request_fingerprint varchar(64);

ALTER TABLE scep_transaction
    ADD CONSTRAINT scep_renewal_transaction_scope_key UNIQUE (scep_profile_uuid, transaction_id, renewal);
