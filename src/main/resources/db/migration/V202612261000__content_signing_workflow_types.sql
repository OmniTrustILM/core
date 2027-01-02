-- Document, code and custom signing replace CONTENT_SIGNING as signing workflow types.
-- Each version takes the type of its own signature family. The CONTENT_SIGNING connector feature keeps its name.
UPDATE signing_profile_version
SET workflow_type = CASE
        WHEN lower(signature_family) IN ('pades', 'xades', 'cades', 'jades') THEN 'DOCUMENT_SIGNING'
        ELSE 'CUSTOM_SIGNING'
    END
WHERE workflow_type = 'CONTENT_SIGNING';

UPDATE signing_profile
SET workflow_type = latest.workflow_type
FROM signing_profile_version latest
WHERE latest.signing_profile_uuid = signing_profile.uuid
  AND latest.version = signing_profile.latest_version
  AND signing_profile.workflow_type = 'CONTENT_SIGNING';
