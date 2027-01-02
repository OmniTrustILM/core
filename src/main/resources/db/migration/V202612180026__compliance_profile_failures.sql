-- Keep compliance_result readable by nodes that reject unknown JSON properties.
ALTER TABLE certificate ADD COLUMN compliance_profile_failures jsonb;
ALTER TABLE certificate_request ADD COLUMN compliance_profile_failures jsonb;
ALTER TABLE cryptographic_key_item ADD COLUMN compliance_profile_failures jsonb;
ALTER TABLE secret ADD COLUMN compliance_profile_failures jsonb;
