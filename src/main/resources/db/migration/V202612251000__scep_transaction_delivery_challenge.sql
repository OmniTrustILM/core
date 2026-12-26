ALTER TABLE scep_transaction
    ADD COLUMN legacy_signer_key_fingerprint varchar(64),
    ADD COLUMN delivery_challenge_source varchar,
    ADD COLUMN delivery_challenge_ciphertext varchar;
