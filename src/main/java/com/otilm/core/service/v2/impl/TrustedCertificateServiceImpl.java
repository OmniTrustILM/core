package com.otilm.core.service.v2.impl;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.NotSupportedException;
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
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.core.mapper.workflows.PaginationResponseMapper;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.provisioning.ProvisioningException;
import com.otilm.core.provisioning.TrustedCertificateProvisioningApiClient;
import com.otilm.core.provisioning.TrustedCertificateProvisioningDTO;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.v2.TrustedCertificateExternalService;
import com.otilm.core.util.RequestValidatorHelper;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Comparator;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.HttpClientErrorException;

/**
 * Implementation of {@link TrustedCertificateExternalService}. List and detail read the provisioning records until Core
 * owns the trust list, so the list is paged in memory and offers no filters or sorting.
 */
@Service(Resource.Codes.TRUSTED_CERTIFICATE)
@RequiredArgsConstructor
public class TrustedCertificateServiceImpl implements TrustedCertificateExternalService {

    private static final Logger logger = LoggerFactory.getLogger(TrustedCertificateServiceImpl.class);
    private static final String NOT_IMPLEMENTED_YET = "Not implemented yet";
    private static final Comparator<TrustedCertificateListDto> BY_SUBJECT = Comparator
            .comparing(TrustedCertificateListDto::getSubject, Comparator.nullsLast(Comparator.naturalOrder()));

    private final TrustedCertificateProvisioningApiClient trustedCertificateProvisioningApiClient;

    @Override
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.LIST)
    public PaginationResponseDto<TrustedCertificateListDto> listTrustedCertificates(SearchRequestDto request) {
        RequestValidatorHelper.revalidateSearchRequestDto(request);
        if (!request.getFilters().isEmpty() || request.getSort() != null) {
            throw new NotSupportedException("Filtering and sorting trusted certificates are not supported yet");
        }
        logger.debug("Listing trusted certificates");
        List<TrustedCertificateListDto> all;
        try {
            all = trustedCertificateProvisioningApiClient
                    .listTrustedCertificates()
                    .stream()
                    .map(provisioningDto -> fill(new TrustedCertificateListDto(), provisioningDto))
                    .sorted(BY_SUBJECT)
                    .toList();
        } catch (Exception e) {
            throw new ProvisioningException("Failed to list trusted certificates", e);
        }
        logger.debug("Found {} trusted certificates", all.size());
        int itemsPerPage = request.getItemsPerPage();
        int pageNumber = request.getPageNumber();
        List<TrustedCertificateListDto> page = all
                .stream()
                .skip((long) (pageNumber - 1) * itemsPerPage)
                .limit(itemsPerPage)
                .toList();
        return PaginationResponseMapper.toDto(page, pageNumber, itemsPerPage, all.size());
    }

    @Override
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.LIST)
    public List<SearchFieldDataByGroupDto> getSearchableFieldInformationByGroup() {
        return List.of();
    }

    @Override
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.DETAIL)
    public TrustedCertificateDto getTrustedCertificate(SecuredUUID uuid) throws NotFoundException {
        logger.debug("Getting trusted certificate with UUID: {}", uuid);
        try {
            TrustedCertificateProvisioningDTO provisioningDto = trustedCertificateProvisioningApiClient
                    .getTrustedCertificate(uuid.toString());
            return mapToDto(provisioningDto);
        } catch (HttpClientErrorException.NotFound e) {
            throw new NotFoundException("Trusted certificate", uuid.toString());
        } catch (Exception e) {
            throw new ProvisioningException("Failed to get trusted certificate " + uuid, e);
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.CREATE)
    public TrustedCertificateBulkResultDto addTrustedCertificates(TrustedCertificateAddRequestDto request) {
        throw new NotSupportedException(NOT_IMPLEMENTED_YET);
    }

    @Override
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.UPDATE)
    public TrustedCertificateBulkResultDto updateTrustedCertificates(TrustedCertificateUpdateRequestDto request) {
        throw new NotSupportedException(NOT_IMPLEMENTED_YET);
    }

    @Override
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.DELETE)
    public TrustedCertificateBulkResultDto removeTrustedCertificates(TrustedCertificateRemoveRequestDto request) {
        throw new NotSupportedException(NOT_IMPLEMENTED_YET);
    }

    @Override
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.UPDATE)
    public TrustedCertificateBulkResultDto applyTrustedCertificates(TrustedCertificateApplyRequestDto request) {
        throw new NotSupportedException(NOT_IMPLEMENTED_YET);
    }

    @Override
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.LIST)
    public TrustedCertificatePlatformDto getPlatformTrust() {
        throw new NotSupportedException(NOT_IMPLEMENTED_YET);
    }

    private static TrustedCertificateDto mapToDto(TrustedCertificateProvisioningDTO provisioningDto) {
        TrustedCertificateDto dto = fill(new TrustedCertificateDto(), provisioningDto);
        dto.setCertificateContent(provisioningDto.certificateContent());
        return dto;
    }

    private static <T extends TrustedCertificateListDto> T fill(T dto,
            TrustedCertificateProvisioningDTO provisioningDto) {
        dto.setUuid(provisioningDto.uuid());
        dto.setIssuer(provisioningDto.issuer());
        dto.setSan(provisioningDto.san());
        dto.setSerialNumber(provisioningDto.serialNumber());
        dto.setSubject(provisioningDto.subject());
        dto.setNotBefore(atUtc(provisioningDto.notBefore()));
        dto.setNotAfter(atUtc(provisioningDto.notAfter()));
        return dto;
    }

    /** Provisioning reports certificate validity in UTC without the offset. */
    private static OffsetDateTime atUtc(LocalDateTime provisioningTime) {
        return provisioningTime == null ? null : provisioningTime.atOffset(ZoneOffset.UTC);
    }
}
