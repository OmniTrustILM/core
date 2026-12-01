package com.otilm.core.service.handler.authority;

import com.otilm.api.exception.ConnectorException;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.connector.v3.authority.CvcaRolloverPrepareResponseDto;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.RaProfile;
import java.util.List;

/**
 * v3-only capability, served by a connector that declares the cvcaKeyRollover feature flag: stage, activate and cancel
 * the key rollover of a CVCA. The certificate of the CVCA travels as Base64 of its DER; no key does.
 */
public interface CvcaKeyRolloverCapability {

    /** Stages a new key for the CVCA, with the next holder reference, and returns its certificates. */
    CvcaRolloverPrepareResponseDto prepareCvcaRollover(AuthorityInstanceReference authority, RaProfile raProfile,
            String cvcaCertificate, String nextHolderReference) throws ConnectorException;

    /** Makes the staged key of the CVCA the one that signs. */
    void activateCvcaRollover(AuthorityInstanceReference authority, RaProfile raProfile, String cvcaCertificate,
            List<MetadataAttribute> meta) throws ConnectorException;

    /** Discards the staged key of the CVCA. */
    void cancelCvcaRollover(AuthorityInstanceReference authority, RaProfile raProfile, String cvcaCertificate,
            List<MetadataAttribute> meta) throws ConnectorException;
}
