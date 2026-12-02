package com.otilm.core.service.v2;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.core.v2.ClientCvcaRolloverPrepareRequestDto;
import com.otilm.api.model.core.v2.ClientCvcaRolloverPrepareResponseDto;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import java.security.cert.CertificateException;

/** The key rollover of a CVCA, which an operator prepares, activates or cancels through an RA profile. */
public interface CvcaRolloverExternalService {

    /**
     * Stages a new key for the CVCA at its authority, adds the certificates of the new key and the link certificate to
     * the inventory, and relates both to the CVCA with the link relation.
     */
    ClientCvcaRolloverPrepareResponseDto prepareCvcaRollover(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid,
            String certificateUuid, ClientCvcaRolloverPrepareRequestDto request) throws NotFoundException,
            ConnectorException, CertificateException, AlreadyExistException, AttributeException;

    /** Makes the staged key of the CVCA the one that signs. */
    void activateCvcaRollover(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid, String certificateUuid)
            throws NotFoundException, ConnectorException;

    /** Discards the staged key of the CVCA. */
    void cancelCvcaRollover(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid, String certificateUuid)
            throws NotFoundException, ConnectorException;
}
