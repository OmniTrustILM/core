package com.otilm.core.certificate.type.cvc;

import java.util.Map;
import java.util.Optional;
import org.bouncycastle.asn1.eac.EACObjectIdentifiers;

/**
 * The signature algorithms of a CVC key, named by the object identifier of the key (TR-03110 Part 3, appendix A.6.2.2).
 * The SHA-1 variant of ECDSA is not supported: a signature made with it is not accepted.
 */
final class CvcAlgorithms {

    /** The algorithm of a key: the name of the verifier and the name shown for a request. */
    record Algorithm(String verifier, String displayName) {
    }

    private static final Map<String, Algorithm> SUPPORTED = Map
            .ofEntries(
                    Map
                            .entry(EACObjectIdentifiers.id_TA_RSA_v1_5_SHA_1.getId(),
                                    new Algorithm("SHA1withRSA", "SHA1withRSA")),
                    Map
                            .entry(EACObjectIdentifiers.id_TA_RSA_v1_5_SHA_256.getId(),
                                    new Algorithm("SHA256withRSA", "SHA256withRSA")),
                    Map
                            .entry(EACObjectIdentifiers.id_TA_RSA_v1_5_SHA_512.getId(),
                                    new Algorithm("SHA512withRSA", "SHA512withRSA")),
                    Map
                            .entry(EACObjectIdentifiers.id_TA_RSA_PSS_SHA_1.getId(),
                                    new Algorithm("SHA1withRSAandMGF1", "SHA1withRSAandMGF1")),
                    Map
                            .entry(EACObjectIdentifiers.id_TA_RSA_PSS_SHA_256.getId(),
                                    new Algorithm("SHA256withRSAandMGF1", "SHA256withRSAandMGF1")),
                    Map
                            .entry(EACObjectIdentifiers.id_TA_RSA_PSS_SHA_512.getId(),
                                    new Algorithm("SHA512withRSAandMGF1", "SHA512withRSAandMGF1")),
                    Map
                            .entry(EACObjectIdentifiers.id_TA_ECDSA_SHA_224.getId(),
                                    new Algorithm("SHA224withPLAIN-ECDSA", "SHA224withECDSA")),
                    Map
                            .entry(EACObjectIdentifiers.id_TA_ECDSA_SHA_256.getId(),
                                    new Algorithm("SHA256withPLAIN-ECDSA", "SHA256withECDSA")),
                    Map
                            .entry(EACObjectIdentifiers.id_TA_ECDSA_SHA_384.getId(),
                                    new Algorithm("SHA384withPLAIN-ECDSA", "SHA384withECDSA")),
                    Map
                            .entry(EACObjectIdentifiers.id_TA_ECDSA_SHA_512.getId(),
                                    new Algorithm("SHA512withPLAIN-ECDSA", "SHA512withECDSA")));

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
