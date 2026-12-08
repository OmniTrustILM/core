package com.otilm.core.api.web.v2;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.interfaces.core.web.v2.TrustedCertificateController;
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
import com.otilm.api.model.core.logging.enums.Module;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.core.aop.AuditLogged;
import com.otilm.core.aop.AuditOperationDataOverride;
import com.otilm.core.logging.LogResource;
import com.otilm.core.model.trust.TrustedCertificateAddAuditData;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.v2.TrustedCertificateExternalService;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.RestController;

@RestController("trustedCertificateControllerV2")
@RequiredArgsConstructor
public class TrustedCertificateControllerImpl implements TrustedCertificateController {

    private final TrustedCertificateExternalService trustedCertificateService;
    private final AuditOperationDataOverride auditOperationDataOverride;

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.SEARCH_FILTER,
            affiliatedResource = Resource.TRUSTED_CERTIFICATE, operation = Operation.LIST)
    public List<SearchFieldDataByGroupDto> listTrustedCertificateSearchableFields() {
        return trustedCertificateService.getSearchableFieldInformation();
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.TRUSTED_CERTIFICATE, operation = Operation.LIST)
    public PaginationResponseDto<TrustedCertificateListDto> listTrustedCertificates(SearchRequestDto request) {
        return trustedCertificateService.listTrustedCertificates(request, SecurityFilter.create());
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.TRUSTED_CERTIFICATE, operation = Operation.DETAIL)
    public TrustedCertificateDto getTrustedCertificate(@LogResource(uuid = true) UUID uuid) throws NotFoundException {
        return trustedCertificateService.getTrustedCertificate(SecuredUUID.fromUUID(uuid));
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.TRUSTED_CERTIFICATE, operation = Operation.CREATE)
    public TrustedCertificateBulkResultDto addTrustedCertificates(TrustedCertificateAddRequestDto request) {
        // The trust rows do not exist before the call, and an uploaded certificate has no uuid in the request, so the
        // record keeps what was requested and, once the call returns, which certificates it trusted.
        auditOperationDataOverride.set(TrustedCertificateAddAuditData.requested(request));
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);
        auditOperationDataOverride.set(TrustedCertificateAddAuditData.of(request, result));
        return result;
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.TRUSTED_CERTIFICATE, operation = Operation.UPDATE)
    public TrustedCertificateBulkResultDto updateTrustedCertificates(TrustedCertificateUpdateRequestDto request) {
        return trustedCertificateService.updateTrustedCertificates(request);
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.TRUSTED_CERTIFICATE, operation = Operation.DELETE)
    public TrustedCertificateBulkResultDto removeTrustedCertificates(TrustedCertificateRemoveRequestDto request) {
        return trustedCertificateService.removeTrustedCertificates(request);
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.TRUSTED_CERTIFICATE, operation = Operation.UPDATE)
    public TrustedCertificateBulkResultDto applyTrustedCertificates(TrustedCertificateApplyRequestDto request) {
        return trustedCertificateService.applyTrustedCertificates(request);
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.TRUSTED_CERTIFICATE, operation = Operation.LIST)
    public TrustedCertificatePlatformDto getPlatformTrust() {
        return trustedCertificateService.getPlatformTrust();
    }
}
