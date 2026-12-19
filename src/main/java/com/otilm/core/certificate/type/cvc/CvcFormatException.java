package com.otilm.core.certificate.type.cvc;

import com.otilm.api.exception.ValidationException;

/** The content is not a well-formed card verifiable certificate or request; the message is meant for the client. */
public class CvcFormatException extends ValidationException {

    public CvcFormatException(String message) {
        super(message);
    }
}
