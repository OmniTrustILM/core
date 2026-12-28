package com.otilm.core.model.crypto;

/**
 * Where a public key Core holds without a token came from.
 *
 * @param kind what brought the key into the inventory
 * @param name name an operator knows the source by
 */
public record KeyRegistrationSource(Kind kind, String name) {

    public enum Kind {
        CERTIFICATE,
        CERTIFICATE_REQUEST,
        DISCOVERY
    }

    public static KeyRegistrationSource certificate(String name) {
        return new KeyRegistrationSource(Kind.CERTIFICATE, name);
    }

    public static KeyRegistrationSource certificateRequest(String name) {
        return new KeyRegistrationSource(Kind.CERTIFICATE_REQUEST, name);
    }

    public static KeyRegistrationSource discovery(String name) {
        return new KeyRegistrationSource(Kind.DISCOVERY, name);
    }

    /** The message the key's event history records the registration with. */
    public String historyMessage() {
        return switch (kind) {
            case CERTIFICATE -> "Key Registered from Certificate " + name;
            case CERTIFICATE_REQUEST -> "Key Registered from Certificate Request " + name;
            case DISCOVERY -> "Key Discovered by Discovery " + name;
        };
    }
}
