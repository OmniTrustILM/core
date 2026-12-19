package com.otilm.core.certificate.type;

import com.otilm.api.exception.ConnectorCommunicationException;
import com.otilm.core.dao.entity.Connector;

/**
 * The connector of an RA profile's authority could not be reached when asked which certificate types the authority
 * issues.
 */
public class CertificateTypesConnectorUnreachableException extends CertificateTypesUnavailableException {

    public CertificateTypesConnectorUnreachableException(String raProfileName, Connector connector,
            ConnectorCommunicationException cause) {
        super(raProfileName, connector, cause);
    }
}
