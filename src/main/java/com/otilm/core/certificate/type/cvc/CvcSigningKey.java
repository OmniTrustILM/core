package com.otilm.core.certificate.type.cvc;

/**
 * What a CVC request needs to know about the key that signs it before its body is built.
 *
 * @param publicKeyInfo the public key as an X.509 SubjectPublicKeyInfo
 * @param algorithm the algorithm the key signs with under the selected signature attributes
 */
public record CvcSigningKey(byte[] publicKeyInfo, CvcSignatureAlgorithm algorithm) {
}
