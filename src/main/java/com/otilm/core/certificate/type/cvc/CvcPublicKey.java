package com.otilm.core.certificate.type.cvc;

/**
 * The public key of a CVC or a request: the object identifier that names the signature algorithm, the public point and,
 * where the structure allows, the domain parameters.
 *
 * @param oid the object identifier of the signature algorithm of the key
 * @param point the public point, uncompressed
 * @param parameters the domain parameters, or null when the key leaves them to the CVCA
 */
public record CvcPublicKey(String oid, byte[] point, CvcDomainParameters parameters) {
}
