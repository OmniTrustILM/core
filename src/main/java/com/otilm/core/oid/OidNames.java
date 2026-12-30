package com.otilm.core.oid;

import com.otilm.api.model.core.oid.OidCategory;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;

/** Names of object identifiers for display: the platform's own and custom ones first, then the standard ones. */
public final class OidNames {

    /** Identifiers common in certificates and requests that are neither system OIDs nor algorithms. */
    private static final Map<String, String> STANDARD = Map
            .ofEntries(Map.entry("1.2.840.10045.2.1", "EC Public Key"), Map.entry("1.2.840.113549.1.1.8", "MGF1"),
                    Map.entry("1.2.840.113549.1.9.7", "Challenge Password"),
                    Map.entry("1.2.840.113549.1.9.14", "Extension Request"),
                    Map.entry("1.3.6.1.4.1.11129.2.4.2", "Signed Certificate Timestamps"),
                    Map.entry("1.3.6.1.5.5.7.1.1", "Authority Information Access"),
                    Map.entry("1.3.6.1.5.5.7.1.3", "Qualified Certificate Statements"),
                    Map.entry("1.3.6.1.5.5.7.1.11", "Subject Information Access"),
                    Map.entry("1.3.6.1.5.5.7.2.1", "Certification Practice Statement"),
                    Map.entry("1.3.6.1.5.5.7.2.2", "User Notice"), Map.entry("1.3.6.1.5.5.7.48.1", "OCSP"),
                    Map.entry("1.3.6.1.5.5.7.48.2", "CA Issuers"), Map.entry("2.5.29.17", "Subject Alternative Name"),
                    Map.entry("2.5.29.18", "Issuer Alternative Name"),
                    Map.entry("2.5.29.31", "CRL Distribution Points"), Map.entry("2.5.29.32", "Certificate Policies"),
                    Map.entry("2.5.29.32.0", "Any Policy"), Map.entry("2.5.29.33", "Policy Mappings"),
                    Map.entry("2.5.29.35", "Authority Key Identifier"), Map.entry("2.5.29.36", "Policy Constraints"),
                    Map.entry("2.5.29.46", "Freshest CRL"), Map.entry("2.5.29.54", "Inhibit Any Policy"));

    private static final DefaultAlgorithmNameFinder ALGORITHMS = new DefaultAlgorithmNameFinder();

    private OidNames() {
    }

    /** The name of the identifier, or empty when it is known neither to the platform nor as a standard one. */
    public static Optional<String> find(String oid) {
        return registered(oid).or(() -> Optional.ofNullable(STANDARD.get(oid))).or(() -> algorithm(oid));
    }

    private static Optional<String> registered(String oid) {
        return Arrays
                .stream(OidCategory.values())
                .map(OidHandler::getOidCache)
                .filter(Objects::nonNull)
                .map(entries -> entries.get(oid))
                .filter(Objects::nonNull)
                .map(OidRecord::displayName)
                .findFirst();
    }

    private static Optional<String> algorithm(String oid) {
        ASN1ObjectIdentifier identifier = new ASN1ObjectIdentifier(oid);
        return ALGORITHMS.hasAlgorithmName(identifier)
                ? Optional.of(ALGORITHMS.getAlgorithmName(identifier))
                : Optional.ofNullable(ECNamedCurveTable.getName(identifier));
    }
}
