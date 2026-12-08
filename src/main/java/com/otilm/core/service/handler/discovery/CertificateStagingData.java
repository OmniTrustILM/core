package com.otilm.core.service.handler.discovery;

import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.connector.discovery.DiscoveryProviderCertificateDataDto;
import com.otilm.api.model.core.certificate.CertificateType;
import java.time.OffsetDateTime;
import java.util.List;

/** Certificate content and occurrence data for staging. A missing type defaults to X.509. */
public record CertificateStagingData(String ref, String content, CertificateType type, List<MetadataAttribute> meta,
        Long sequence, OffsetDateTime discoveredAt) {

    public CertificateStagingData {
        type = type == null ? CertificateType.X509 : type;
    }

    public static CertificateStagingData fromV1(DiscoveryProviderCertificateDataDto data) {
        return new CertificateStagingData(data.getUuid(), data.getBase64Content(), CertificateType.X509, data.getMeta(),
                null, null);
    }
}
