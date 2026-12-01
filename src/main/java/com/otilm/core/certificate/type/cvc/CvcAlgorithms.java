package com.otilm.core.certificate.type.cvc;

import java.util.Map;
import java.util.Optional;
import org.bouncycastle.asn1.eac.EACObjectIdentifiers;

/**
 * The signature algorithms of a CVC key, named by the object identifier of the key (TR-03110 Part 3, appendix A.6.2.2).
 * The SHA-1 variant is not supported: a signature made with it is not accepted.
 */
final class CvcAlgorithms {

    /** The algorithm of a key: the name of the verifier and the name shown for a request. */
    record Algorithm(String verifier, String displayName) {
    }

    private static final Map<String, Algorithm> SUPPORTED = Map
            .of(EACObjectIdentifiers.id_TA_ECDSA_SHA_224.getId(),
                    new Algorithm("SHA224withPLAIN-ECDSA", "SHA224withECDSA"),
                    EACObjectIdentifiers.id_TA_ECDSA_SHA_256.getId(),
                    new Algorithm("SHA256withPLAIN-ECDSA", "SHA256withECDSA"),
                    EACObjectIdentifiers.id_TA_ECDSA_SHA_384.getId(),
                    new Algorithm("SHA384withPLAIN-ECDSA", "SHA384withECDSA"),
                    EACObjectIdentifiers.id_TA_ECDSA_SHA_512.getId(),
                    new Algorithm("SHA512withPLAIN-ECDSA", "SHA512withECDSA"));

    private static final String RSA_KEY_PREFIX = EACObjectIdentifiers.id_TA_RSA.getId() + ".";

    private CvcAlgorithms() {
    }

    static Optional<Algorithm> of(String oid) {
        return Optional.ofNullable(SUPPORTED.get(oid));
    }

    static boolean isRsaKey(String oid) {
        return oid.startsWith(RSA_KEY_PREFIX);
    }
}
