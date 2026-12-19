package com.otilm.core.service.v2;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.certificate.SearchRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateAddRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateApplyRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateBulkResultDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateListDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificatePlatformDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateRemoveRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateUpdateRequestDto;
import com.otilm.api.model.common.PaginationResponseDto;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import java.util.List;

/**
 * Trusted certificates API v2: which inventory certificates ILM trusts, for which purposes (validation, platform), and
 * the platform's trust.
 */
public interface TrustedCertificateExternalService {

    /** The fields the list filters by, and which of them it sorts by. */
    List<SearchFieldDataByGroupDto> getSearchableFieldInformation();

    /**
     * One page of the trusted certificates that match the filters, sorted by subject unless the request names another
     * order. A list item carries no certificate content.
     *
     * @param request the filters, sort and page
     * @param filter the caller's security filter
     * @return the page
     */
    PaginationResponseDto<TrustedCertificateListDto> listTrustedCertificates(SearchRequestDto request,
            SecurityFilter filter);

    /**
     * Retrieves a trusted certificate by its UUID.
     *
     * @param uuid the trusted certificate UUID
     * @return trusted certificate DTO
     * @throws NotFoundException if certificate not found
     */
    TrustedCertificateDto getTrustedCertificate(SecuredUUID uuid) throws NotFoundException;

    /**
     * Trusts inventory certificates, or one uploaded certificate, for the requested purposes.
     *
     * @param request the certificates and purposes
     * @return one result per distinct requested certificate
     */
    TrustedCertificateBulkResultDto addTrustedCertificates(TrustedCertificateAddRequestDto request);

    /**
     * Replaces the purposes of trusted certificates.
     *
     * @param request the trusted certificates and their new purposes
     * @return one result per distinct requested trusted certificate
     */
    TrustedCertificateBulkResultDto updateTrustedCertificates(TrustedCertificateUpdateRequestDto request);

    /**
     * Removes trust from trusted certificates; the certificates stay in the inventory.
     *
     * @param request the trusted certificates to remove
     * @return one result per distinct requested trusted certificate
     */
    TrustedCertificateBulkResultDto removeTrustedCertificates(TrustedCertificateRemoveRequestDto request);

    /**
     * Re-applies trusted certificates on the platform.
     *
     * @param request the trusted certificates to re-apply, or none for every one that needs it
     * @return one result per distinct trusted certificate
     */
    TrustedCertificateBulkResultDto applyTrustedCertificates(TrustedCertificateApplyRequestDto request);

    /**
     * Reads what the platform trusts and whether this deployment manages it.
     *
     * @return the platform trust
     */
    TrustedCertificatePlatformDto getPlatformTrust();
}
