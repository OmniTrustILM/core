package com.otilm.core.certificate.type.cvc;

/** A card verifiable certificate. */
public record CvcCertificate(CvcBody body, byte[] signature, byte[] encoded) {
}
