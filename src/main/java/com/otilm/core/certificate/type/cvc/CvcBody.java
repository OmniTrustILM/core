package com.otilm.core.certificate.type.cvc;

import java.time.LocalDate;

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
}
