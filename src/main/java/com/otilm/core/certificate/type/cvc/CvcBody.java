package com.otilm.core.certificate.type.cvc;

import java.time.LocalDate;
import java.util.Arrays;
import java.util.Objects;

/**
 * The body of a CVC or of a request, which is the part that is signed.
 *
 * @param authorityReference the reference of the certification authority, or null when a request leaves it out
 * @param authorization null in a request, which has no authorization template
 * @param effectiveDate null in a request
 * @param expirationDate the last day of validity, null in a request
 * @param encoded the body as it was read, which is what the signature covers
 */
public record CvcBody(String authorityReference, CvcPublicKey publicKey, String holderReference,
        CvcAuthorization authorization, LocalDate effectiveDate, LocalDate expirationDate, byte[] encoded) {

    @Override
    public boolean equals(Object other) {
        return other instanceof CvcBody(String otherAuthorityReference, CvcPublicKey otherPublicKey, String otherHolderReference, CvcAuthorization otherAuthorization, LocalDate otherEffectiveDate, LocalDate otherExpirationDate, byte[] otherEncoded)
                && Objects.equals(authorityReference, otherAuthorityReference)
                && Objects.equals(publicKey, otherPublicKey) && Objects.equals(holderReference, otherHolderReference)
                && Objects.equals(authorization, otherAuthorization)
                && Objects.equals(effectiveDate, otherEffectiveDate)
                && Objects.equals(expirationDate, otherExpirationDate) && Arrays.equals(encoded, otherEncoded);
    }

    @Override
    public int hashCode() {
        return Objects
                .hash(authorityReference, publicKey, holderReference, authorization, effectiveDate, expirationDate,
                        Arrays.hashCode(encoded));
    }

    @Override
    public String toString() {
        return "CvcBody[holderReference=" + holderReference + ", authorityReference=" + authorityReference + "]";
    }
}
