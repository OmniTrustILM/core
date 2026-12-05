package com.otilm.core.service.impl;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificateDto;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificateRequestDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.TrustedCertificateExternalService;
import com.otilm.core.service.TrustedCertificateInternalService;
import com.otilm.core.service.trust.PlatformTrustEntry;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/**
 * The deprecated v1 trusted certificates API: platform trust in its 2.20.0 shape, under the platform's uuids. An
 * adapter over the v2 service, so the trust rules and the platform calls live there alone.
 *
 * <p>
 * No class-level transaction: create and delete reach the platform, and a transaction around them would hold a
 * connection across the call.
 */
@Service("trustedCertificateServiceV1")
@RequiredArgsConstructor
public class TrustedCertificateServiceImpl implements TrustedCertificateExternalService {

    private final TrustedCertificateInternalService trustedCertificateInternalService;

    @Override
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.LIST)
    public List<TrustedCertificateDto> listTrustedCertificates() {
        return trustedCertificateInternalService
                .listPlatformTrust()
                .stream()
                .map(TrustedCertificateServiceImpl::toV1Item)
                .toList();
    }

    @Override
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.DETAIL)
    public TrustedCertificateDto getTrustedCertificate(SecuredUUID uuid) throws NotFoundException {
        return toV1Item(trustedCertificateInternalService.getPlatformTrustEntry(uuid.toString()));
    }

    @Override
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.CREATE)
    public TrustedCertificateDto createTrustedCertificate(TrustedCertificateRequestDto request)
            throws AlreadyExistException {
        String platformUuid = trustedCertificateInternalService.addPlatformTrust(request.getCertificateContent());
        TrustedCertificateDto created = new TrustedCertificateDto();
        created.setUuid(platformUuid);
        return created;
    }

    @Override
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.DELETE)
    public void deleteTrustedCertificate(SecuredUUID uuid) throws NotFoundException {
        trustedCertificateInternalService.removePlatformTrust(uuid.toString());
    }

    private static TrustedCertificateDto toV1Item(PlatformTrustEntry entry) {
        TrustedCertificateDto item = new TrustedCertificateDto();
        item.setUuid(entry.platformUuid());
        item.setCertificateContent(entry.certificateContent());
        item.setIssuer(entry.issuerDn());
        item.setSubject(entry.subjectDn());
        item.setSerialNumber(entry.serialNumber());
        item.setSan(String.join(",", entry.subjectAlternativeNames()));
        item.setThumbprint(entry.sha1Thumbprint());
        item.setNotBefore(entry.notBefore());
        item.setNotAfter(entry.notAfter());
        return item;
    }
}
