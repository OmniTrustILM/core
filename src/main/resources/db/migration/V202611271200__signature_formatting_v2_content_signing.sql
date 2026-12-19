-- ConnectorInterface dropped CONTENT_SIGNING_FORMATTING, so this migration rewrites Core's stored rows into the new form.
-- An upgraded connector also advertises signatureFormatting v2 itself on its next reconnect.

UPDATE connector_interface
SET interface = 'SIGNATURE_FORMATTING',
    version   = 'v2',
    features  = array_append(COALESCE(features, ARRAY []::TEXT[]), 'CONTENT_SIGNING')
WHERE interface = 'CONTENT_SIGNING_FORMATTING';
