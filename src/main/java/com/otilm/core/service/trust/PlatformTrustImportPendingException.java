package com.otilm.core.service.trust;

import com.otilm.api.exception.PlatformException;

/**
 * The first import of the platform's trust after an upgrade has not completed, so the trusted certificates do not yet
 * hold everything the platform trusts. The deprecated v1 API answers 503 rather than a list a client could act on.
 */
public class PlatformTrustImportPendingException extends RuntimeException implements PlatformException {

    public PlatformTrustImportPendingException() {
        super("Platform trust is still being imported; retry later");
    }
}
