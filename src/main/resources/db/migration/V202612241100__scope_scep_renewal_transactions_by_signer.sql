ALTER TABLE scep_transaction
    DROP CONSTRAINT scep_renewal_transaction_scope_key,
    ADD CONSTRAINT scep_renewal_transaction_scope_key
        UNIQUE (scep_profile_uuid, transaction_id, renewal_signer_fingerprint);
