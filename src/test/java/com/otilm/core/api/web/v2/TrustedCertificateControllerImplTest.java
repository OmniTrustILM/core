package com.otilm.core.api.web.v2;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePurpose;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateAddRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateBulkItemDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateBulkResultDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.logging.enums.Module;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.api.model.core.secret.UploadedFile;
import com.otilm.core.aop.AuditLogged;
import com.otilm.core.aop.AuditOperationDataOverride;
import com.otilm.core.model.trust.TrustedCertificateAddAuditData;
import com.otilm.core.service.v2.TrustedCertificateExternalService;
import java.io.Serializable;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TrustedCertificateControllerImplTest {

    @Mock
    private TrustedCertificateExternalService trustedCertificateService;
    @Mock
    private AuditOperationDataOverride auditOperationDataOverride;

    @InjectMocks
    private TrustedCertificateControllerImpl controller;

    @Test
    void auditsEachEndpoint_whenItIsPublic() {
        // given
        List<Method> endpoints = Arrays
                .stream(TrustedCertificateControllerImpl.class.getDeclaredMethods())
                .filter(method -> Modifier.isPublic(method.getModifiers()))
                .toList();

        // when
        List<String> unaudited = endpoints
                .stream()
                .filter(method -> method.getAnnotation(AuditLogged.class) == null)
                .map(Method::getName)
                .toList();

        // then
        assertThat(endpoints).hasSize(8);
        assertThat(unaudited).isEmpty();
    }

    @ParameterizedTest
    @MethodSource("auditedOperations")
    void recordsTheOperationOnTrustedCertificates_whenTheEndpointIsCalled(String endpoint,
            Operation expectedOperation) {
        // given
        Method method = endpointNamed(endpoint);

        // when
        AuditLogged audit = method.getAnnotation(AuditLogged.class);

        // then
        assertThat(audit.operation()).isEqualTo(expectedOperation);
        assertThat(audit.resource()).isEqualTo(Resource.TRUSTED_CERTIFICATE);
        assertThat(audit.module()).isEqualTo(Module.CORE);
    }

    @Test
    void recordsTheSearchFiltersOfTrustedCertificates_whenListingTheSearchableFields() {
        // given
        Method method = endpointNamed("listTrustedCertificateSearchableFields");

        // when
        AuditLogged audit = method.getAnnotation(AuditLogged.class);

        // then
        assertThat(audit.resource()).isEqualTo(Resource.SEARCH_FILTER);
        assertThat(audit.affiliatedResource()).isEqualTo(Resource.TRUSTED_CERTIFICATE);
        assertThat(audit.operation()).isEqualTo(Operation.LIST);
    }

    @Test
    void recordsTheRequestedCertificatesAsOperationData_whenAdding() {
        // given
        String requestedUuid = UUID.randomUUID().toString();
        TrustedCertificateAddRequestDto request = new TrustedCertificateAddRequestDto();
        request.setCertificateUuids(List.of(requestedUuid));
        request.setPurposes(EnumSet.of(TrustedCertificatePurpose.VALIDATION));
        String trustUuid = UUID.randomUUID().toString();
        when(trustedCertificateService.addTrustedCertificates(request))
                .thenReturn(aResult(anItem(requestedUuid, trustUuid, true)));

        // when
        controller.addTrustedCertificates(request);

        // then
        assertThat(lastOperationData())
                .isEqualTo(new TrustedCertificateAddAuditData(List.of(requestedUuid),
                        List.of(new TrustedCertificateAddAuditData.Trusted(requestedUuid, trustUuid))));
    }

    @Test
    void recordsTheTrustedFingerprint_whenAddingByFile() {
        // given
        TrustedCertificateAddRequestDto request = new TrustedCertificateAddRequestDto();
        request.setCertificateContent(new UploadedFile("certificate".getBytes(StandardCharsets.UTF_8)));
        request.setPurposes(EnumSet.of(TrustedCertificatePurpose.VALIDATION));
        String uploadedFingerprint = "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b";
        String trustUuid = UUID.randomUUID().toString();
        when(trustedCertificateService.addTrustedCertificates(request))
                .thenReturn(aResult(anItem(uploadedFingerprint, trustUuid, true)));

        // when
        controller.addTrustedCertificates(request);

        // then
        assertThat(lastOperationData())
                .isEqualTo(new TrustedCertificateAddAuditData(List.of(),
                        List.of(new TrustedCertificateAddAuditData.Trusted(uploadedFingerprint, trustUuid))));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Arguments> auditedOperations() {
        return Stream
                .of(arguments("listTrustedCertificates", Operation.LIST), arguments("getPlatformTrust", Operation.LIST),
                        arguments("getTrustedCertificate", Operation.DETAIL),
                        arguments("addTrustedCertificates", Operation.CREATE),
                        arguments("updateTrustedCertificates", Operation.UPDATE),
                        arguments("applyTrustedCertificates", Operation.UPDATE),
                        arguments("removeTrustedCertificates", Operation.DELETE));
    }

    private Serializable lastOperationData() {
        ArgumentCaptor<Serializable> operationData = ArgumentCaptor.forClass(Serializable.class);
        verify(auditOperationDataOverride, atLeastOnce()).set(operationData.capture());
        return operationData.getValue();
    }

    private static TrustedCertificateBulkResultDto aResult(TrustedCertificateBulkItemDto... items) {
        TrustedCertificateBulkResultDto result = new TrustedCertificateBulkResultDto();
        result.setItems(List.of(items));
        return result;
    }

    private static TrustedCertificateBulkItemDto anItem(String reference, String uuid, boolean success) {
        TrustedCertificateBulkItemDto item = new TrustedCertificateBulkItemDto();
        item.setReference(reference);
        item.setUuid(uuid);
        item.setSuccess(success);
        return item;
    }

    private static Method endpointNamed(String name) {
        return Arrays
                .stream(TrustedCertificateControllerImpl.class.getDeclaredMethods())
                .filter(method -> method.getName().equals(name) && Modifier.isPublic(method.getModifiers()))
                .findFirst()
                .orElseThrow();
    }
}
