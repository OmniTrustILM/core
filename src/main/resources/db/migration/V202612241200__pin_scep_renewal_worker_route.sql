ALTER TABLE certificate_protocol_association
    ADD COLUMN scep_renewal_ra_profile_uuid UUID,
    ADD COLUMN scep_renewal_authority_uuid UUID;

UPDATE certificate_protocol_association AS association
SET scep_renewal_ra_profile_uuid = binding.renewal_ra_profile_uuid,
    scep_renewal_authority_uuid = binding.renewal_authority_uuid
FROM scep_transaction AS binding
WHERE association.certificate_uuid = binding.certificate_uuid
  AND association.protocol = 'SCEP'
  AND association.protocol_profile_uuid = binding.scep_profile_uuid
  AND binding.renewal IS TRUE;
