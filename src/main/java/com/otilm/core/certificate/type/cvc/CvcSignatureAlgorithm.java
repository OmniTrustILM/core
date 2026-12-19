package com.otilm.core.certificate.type.cvc;

/**
 * How a CVC request is signed: the hash and the scheme, which together name the algorithm of the key of the request.
 *
 * @param hash SHA-224, SHA-256, SHA-384 or SHA-512 for ECDSA; SHA-256 or SHA-512 for RSA
 * @param scheme the signature scheme
 */
public record CvcSignatureAlgorithm(String hash, Scheme scheme) {

    public enum Scheme {
        ECDSA,
        RSA_PKCS1_V1_5,
        RSA_PSS
    }
}
