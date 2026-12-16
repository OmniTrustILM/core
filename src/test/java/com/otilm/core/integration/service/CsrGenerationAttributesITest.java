package com.otilm.core.integration.service;

import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.properties.DataAttributeProperties;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.raprofile.AttributeSetMergeMode;
import com.otilm.api.model.core.raprofile.RaProfileCertificateRequestAttributesUpdateDto;
import com.otilm.api.model.core.raprofile.RaProfileDto;
import com.otilm.api.model.core.raprofile.ValueSourceBindingDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.api.model.core.settings.SettingsSectionCategory;
import com.otilm.core.attribute.CvcRequestAttributes;
import com.otilm.core.certificate.request.DefaultRequestAttributeSet;
import com.otilm.core.certificate.type.AuthorityCertificateTypes;
import com.otilm.core.certificate.type.CertificateTypesUnavailableException;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.RaProfileCertificateRequestAttribute;
import com.otilm.core.dao.entity.Setting;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.RaProfileCertificateRequestAttributeRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.SettingRepository;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CertificateExternalService;
import com.otilm.core.service.RaProfileCertificateRequestAttributeService;
import com.otilm.core.service.RaProfileExternalService;
import com.otilm.core.service.v2.ExtendedAttributeService;
import com.otilm.core.service.writer.RaProfileCertificateRequestAttributeWriter;
import com.otilm.core.util.AttributeDefinitionUtils;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import static com.otilm.core.util.builders.MappedDataAttributeV3Builder.aMappedDataAttribute;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

class CsrGenerationAttributesITest extends BaseSpringBootTest {

    @Autowired
    private CertificateExternalService certificateService;
    @Autowired
    private RaProfileExternalService raProfileService;
    @Autowired
    private RaProfileCertificateRequestAttributeService requestAttributeService;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private RaProfileCertificateRequestAttributeWriter writer;
    @Autowired
    private SettingRepository settingRepository;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private RaProfileCertificateRequestAttributeRepository raProfileCertificateRequestAttributeRepository;

    // Stub the connector dynamic-set fetch so no test needs a live authority/connector round-trip.
    @MockitoBean
    private ExtendedAttributeService extendedAttributeService;

    @MockitoBean
    private AuthorityCertificateTypes authorityCertificateTypes;

    private static DataAttributeV3 def(String uuid, String name) {
        DataAttributeV3 attribute = new DataAttributeV3();
        attribute.setUuid(uuid);
        attribute.setName(name);
        attribute.setContentType(AttributeContentType.STRING);
        DataAttributeProperties properties = new DataAttributeProperties();
        properties.setLabel(name);
        attribute.setProperties(properties);
        return attribute;
    }

    private RaProfile newEnabledRaProfile() {
        RaProfile raProfile = new RaProfile();
        raProfile.setName("rp-" + UUID.randomUUID());
        raProfile.setEnabled(true);
        return raProfileRepository.save(raProfile);
    }

    private RaProfile newProfileWithAuthority(String authorityInstanceUuid, AttributeSetMergeMode mergeMode) {
        Connector connector = new Connector();
        connector.setUrl("http://localhost/" + UUID.randomUUID());
        connector.setVersion(ConnectorVersion.V1);
        connector.setStatus(ConnectorStatus.CONNECTED);
        connector = connectorRepository.save(connector);

        AuthorityInstanceReference authority = new AuthorityInstanceReference();
        authority.setAuthorityInstanceUuid(authorityInstanceUuid);
        authority.setConnector(connector);
        authority = authorityInstanceReferenceRepository.save(authority);

        RaProfile raProfile = new RaProfile();
        raProfile.setName("rp-" + UUID.randomUUID());
        raProfile.setEnabled(true);
        raProfile.setAuthorityInstanceReference(authority);
        raProfile.setAuthorityInstanceReferenceUuid(authority.getUuid());
        raProfile = raProfileRepository.save(raProfile);

        RaProfileCertificateRequestAttribute requestAttribute = new RaProfileCertificateRequestAttribute();
        requestAttribute.setRaProfile(raProfile);
        requestAttribute.setMergeMode(mergeMode);
        raProfileCertificateRequestAttributeRepository.save(requestAttribute);
        return raProfile;
    }

    @Test
    void withProfileReturnsTheResolvedSetNotTheSeed() throws Exception {
        // given: an enabled profile with a stored STATIC_ONLY set; no authority -> no connector fetch
        RaProfile raProfile = newEnabledRaProfile();
        writer
                .saveStaticSet(raProfile, AttributeDefinitionUtils.serialize(List.of(def("s1", "department"))),
                        AttributeSetMergeMode.STATIC_ONLY, null);

        // when
        List<BaseAttribute> resolved = certificateService
                .getCsrGenerationAttributes(SecuredUUID.fromUUID(raProfile.getUuid()));

        // then: the configured set shapes the response, and the connector was never consulted
        assertThat(resolved).extracting(BaseAttribute::getName).containsExactly("department");
        verify(extendedAttributeService, never()).listCertificateRequestAttributes(any());
    }

    @Test
    void withProfileFallsBackToPlatformDefaultSetWhenNothingConfigured() throws Exception {
        // given: an enabled profile with no static set and no authority
        RaProfile raProfile = newEnabledRaProfile();

        // when
        List<BaseAttribute> resolved = certificateService
                .getCsrGenerationAttributes(SecuredUUID.fromUUID(raProfile.getUuid()));

        // then: the platform default set (built-in seed while unset)
        assertThat(resolved)
                .extracting(BaseAttribute::getName)
                .containsExactlyElementsOf(
                        DefaultRequestAttributeSet.seed().stream().map(BaseAttribute::getName).toList());
    }

    @Test
    void connectorWithoutRequestSchemaFallsBackToPlatformDefaultSet() throws Exception {
        // Regression against 2.19.x: an authority whose connector does not serve /request/attributes resolves to an
        // empty connector set (the adapter maps 404 / OPERATION_NOT_SUPPORTED / bare 501 to empty), and resolution
        // must land on the platform default set exactly as it did before the connector was consulted at all.
        RaProfile raProfile = newProfileWithAuthority("2", AttributeSetMergeMode.MERGE);
        when(extendedAttributeService.listCertificateRequestAttributes(any())).thenReturn(List.of());

        List<BaseAttribute> resolved = certificateService
                .getCsrGenerationAttributes(SecuredUUID.fromUUID(raProfile.getUuid()));

        assertThat(resolved)
                .extracting(BaseAttribute::getName)
                .containsExactlyElementsOf(
                        DefaultRequestAttributeSet.seed().stream().map(BaseAttribute::getName).toList());
        // The request schema is the only connector consultation: the issue-operation schema is a different axis.
        verify(extendedAttributeService).listCertificateRequestAttributes(any());
        verifyNoMoreInteractions(extendedAttributeService);
    }

    @Test
    void connectorWithoutRequestSchemaFallsBackToTheStaticOverride() throws Exception {
        // The other half of the 2.19.x behaviour: a profile carrying a static set keeps it when the connector
        // contributes nothing, rather than being flattened onto the platform default.
        RaProfile raProfile = newProfileWithAuthority("3", AttributeSetMergeMode.MERGE);
        writer
                .saveStaticSet(raProfile, AttributeDefinitionUtils.serialize(List.of(def("s1", "department"))),
                        AttributeSetMergeMode.MERGE, null);
        when(extendedAttributeService.listCertificateRequestAttributes(any())).thenReturn(List.of());

        List<BaseAttribute> resolved = certificateService
                .getCsrGenerationAttributes(SecuredUUID.fromUUID(raProfile.getUuid()));

        assertThat(resolved).extracting(BaseAttribute::getName).containsExactly("department");
    }

    @Test
    void withProfileMergesPersistedConnectorSet() throws Exception {
        // given: an enabled profile with a persisted authority/connector reference
        RaProfile raProfile = newProfileWithAuthority("1", AttributeSetMergeMode.MERGE);
        when(extendedAttributeService.listCertificateRequestAttributes(any()))
                .thenReturn(List.of(def("c1", "connector-attr")));

        // when
        List<BaseAttribute> resolved = certificateService
                .getCsrGenerationAttributes(SecuredUUID.fromUUID(raProfile.getUuid()));

        // then: the stubbed connector set is projected, and the connector attribute fetch was invoked
        assertThat(resolved).extracting(BaseAttribute::getName).containsExactly("connector-attr");
        verify(extendedAttributeService).listCertificateRequestAttributes(any());
    }

    @Test
    void returnsTheX509Attributes_whenTheAuthorityIssuesBothX509AndCvc() throws Exception {
        // given: an authority that issues both types, which the fixed CVC set must not replace
        RaProfile raProfile = newProfileWithAuthority("5", AttributeSetMergeMode.MERGE);
        when(authorityCertificateTypes.supportedTypes(raProfile.getUuid()))
                .thenReturn(Set.of(CertificateType.X509, CertificateType.CVC));
        when(extendedAttributeService.listCertificateRequestAttributes(any()))
                .thenReturn(List.of(def("c1", "connector-attr")));

        // when
        List<BaseAttribute> resolved = certificateService
                .getCsrGenerationAttributes(SecuredUUID.fromUUID(raProfile.getUuid()));

        // then
        assertThat(resolved).extracting(BaseAttribute::getName).containsExactly("connector-attr");
    }

    @Test
    void returnsTheHolderReferenceAttribute_whenTheAuthorityIssuesCvcOnly() throws Exception {
        // given: an authority that issues card verifiable certificates only
        RaProfile raProfile = newProfileWithAuthority("4", AttributeSetMergeMode.MERGE);
        when(authorityCertificateTypes.supportedTypes(raProfile.getUuid())).thenReturn(Set.of(CertificateType.CVC));

        // when
        List<BaseAttribute> resolved = certificateService
                .getCsrGenerationAttributes(SecuredUUID.fromUUID(raProfile.getUuid()));

        // then: the fixed CVC set, and no X.509 request attribute set is resolved
        assertThat(resolved)
                .extracting(BaseAttribute::getName)
                .containsExactly(CvcRequestAttributes.HOLDER_REFERENCE_ATTRIBUTE_NAME);
        verify(extendedAttributeService, never()).listCertificateRequestAttributes(any());
    }

    @Test
    void failsTheRead_whenTheCertificateTypesOfTheAuthorityCannotBeRead() throws Exception {
        // given
        RaProfile raProfile = newProfileWithAuthority("13", AttributeSetMergeMode.MERGE);
        Connector connector = raProfile.getAuthorityInstanceReference().getConnector();
        when(authorityCertificateTypes.supportedTypes(raProfile.getUuid()))
                .thenThrow(new CertificateTypesUnavailableException(raProfile.getName(), connector,
                        new ConnectorException("connector is down")));

        // when
        ThrowingCallable reading = () -> certificateService
                .getCsrGenerationAttributes(SecuredUUID.fromUUID(raProfile.getUuid()));

        // then
        assertThatThrownBy(reading).isInstanceOf(CertificateTypesUnavailableException.class);
    }

    @Test
    void refusesRequestAttributes_whenTheAuthorityIssuesCvcOnly() throws Exception {
        // given: an authority that issues card verifiable certificates only
        RaProfile raProfile = newProfileWithAuthority("6", AttributeSetMergeMode.MERGE);
        when(authorityCertificateTypes.supportedTypes(raProfile.getUuid())).thenReturn(Set.of(CertificateType.CVC));
        DataAttributeV3 server = aMappedDataAttribute()
                .withUuid(UUID.randomUUID())
                .withName("server")
                .mappingRdn("2.5.4.3")
                .build();
        RaProfileCertificateRequestAttributesUpdateDto x509Attributes = updateWith(server);

        // when
        ThrowingCallable saving = () -> raProfileService
                .updateRaProfileRequestAttributesConfiguration(readAuthorityUuid(raProfile), readProfileUuid(raProfile),
                        x509Attributes);

        // then
        assertThatThrownBy(saving)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("issues only CVC certificates");
        assertThat(readStoredSet(raProfile)).isEmpty();
    }

    @Test
    void savesRequestAttributes_whenTheAuthorityIssuesBothX509AndCvc() throws Exception {
        // given
        RaProfile raProfile = newProfileWithAuthority("7", AttributeSetMergeMode.MERGE);
        when(authorityCertificateTypes.supportedTypes(raProfile.getUuid()))
                .thenReturn(Set.of(CertificateType.X509, CertificateType.CVC));
        DataAttributeV3 server = aMappedDataAttribute()
                .withUuid(UUID.randomUUID())
                .withName("server")
                .mappingRdn("2.5.4.3")
                .build();
        RaProfileCertificateRequestAttributesUpdateDto x509Attributes = updateWith(server);

        // when
        RaProfileDto updated = raProfileService
                .updateRaProfileRequestAttributesConfiguration(readAuthorityUuid(raProfile), readProfileUuid(raProfile),
                        x509Attributes);

        // then
        assertThat(updated.getCertificateRequestAttributes().getRequestAttributes())
                .extracting(BaseAttribute::getName)
                .containsExactly("server");
    }

    @Test
    void refusesTheMergeMode_whenTheAuthorityIssuesCvcOnly() throws Exception {
        // given
        RaProfile raProfile = newProfileWithAuthority("10", AttributeSetMergeMode.STATIC_ONLY);
        when(authorityCertificateTypes.supportedTypes(raProfile.getUuid())).thenReturn(Set.of(CertificateType.CVC));
        RaProfileCertificateRequestAttributesUpdateDto merging = updateWith();
        merging.setMergeMode(AttributeSetMergeMode.MERGE);

        // when
        ThrowingCallable saving = () -> raProfileService
                .updateRaProfileRequestAttributesConfiguration(readAuthorityUuid(raProfile), readProfileUuid(raProfile),
                        merging);

        // then
        assertThatThrownBy(saving).isInstanceOf(ValidationException.class).hasMessageContaining("only CVC");
    }

    @Test
    void refusesTheExternalRequestStrictness_whenTheAuthorityIssuesCvcOnly() throws Exception {
        // given
        RaProfile raProfile = newProfileWithAuthority("11", AttributeSetMergeMode.STATIC_ONLY);
        when(authorityCertificateTypes.supportedTypes(raProfile.getUuid())).thenReturn(Set.of(CertificateType.CVC));
        RaProfileCertificateRequestAttributesUpdateDto strict = updateWith();
        strict.setMergeMode(AttributeSetMergeMode.STATIC_ONLY);
        strict.setExternalCsrValidationStrict(true);

        // when
        ThrowingCallable saving = () -> raProfileService
                .updateRaProfileRequestAttributesConfiguration(readAuthorityUuid(raProfile), readProfileUuid(raProfile),
                        strict);

        // then
        assertThatThrownBy(saving).isInstanceOf(ValidationException.class).hasMessageContaining("only CVC");
    }

    @Test
    void refusesValueSourceBindings_whenTheAuthorityIssuesCvcOnly() throws Exception {
        // given
        RaProfile raProfile = newProfileWithAuthority("12", AttributeSetMergeMode.STATIC_ONLY);
        when(authorityCertificateTypes.supportedTypes(raProfile.getUuid())).thenReturn(Set.of(CertificateType.CVC));
        ValueSourceBindingDto binding = new ValueSourceBindingDto();
        binding.setAttributeName("server");
        RaProfileCertificateRequestAttributesUpdateDto withBinding = updateWith();
        withBinding.setMergeMode(AttributeSetMergeMode.STATIC_ONLY);
        withBinding.setValueSourceBindings(List.of(binding));

        // when
        ThrowingCallable saving = () -> raProfileService
                .updateRaProfileRequestAttributesConfiguration(readAuthorityUuid(raProfile), readProfileUuid(raProfile),
                        withBinding);

        // then
        assertThatThrownBy(saving).isInstanceOf(ValidationException.class).hasMessageContaining("only CVC");
    }

    @Test
    void clearsTheRequestAttributes_whenTheAuthorityIssuesCvcOnly() throws Exception {
        // given
        RaProfile raProfile = newProfileWithAuthority("8", AttributeSetMergeMode.MERGE);
        writer
                .saveStaticSet(raProfile, AttributeDefinitionUtils.serialize(List.of(def("s1", "department"))),
                        AttributeSetMergeMode.MERGE, null);
        when(authorityCertificateTypes.supportedTypes(raProfile.getUuid())).thenReturn(Set.of(CertificateType.CVC));
        RaProfileCertificateRequestAttributesUpdateDto noAttributes = updateWith();
        noAttributes.setMergeMode(AttributeSetMergeMode.STATIC_ONLY);

        // when
        RaProfileDto updated = raProfileService
                .updateRaProfileRequestAttributesConfiguration(readAuthorityUuid(raProfile), readProfileUuid(raProfile),
                        noAttributes);

        // then
        assertThat(updated.getCertificateRequestAttributes().getRequestAttributes()).isEmpty();
        assertThat(readStoredSet(raProfile)).isEmpty();
    }

    @Test
    void refusesRequestAttributes_whenTheCertificateTypesOfTheAuthorityCannotBeRead() throws Exception {
        // given
        RaProfile raProfile = newProfileWithAuthority("9", AttributeSetMergeMode.MERGE);
        Connector connector = raProfile.getAuthorityInstanceReference().getConnector();
        when(authorityCertificateTypes.supportedTypes(raProfile.getUuid()))
                .thenThrow(new CertificateTypesUnavailableException(raProfile.getName(), connector,
                        new ConnectorException("connector is down")));
        DataAttributeV3 server = aMappedDataAttribute()
                .withUuid(UUID.randomUUID())
                .withName("server")
                .mappingRdn("2.5.4.3")
                .build();
        RaProfileCertificateRequestAttributesUpdateDto x509Attributes = updateWith(server);

        // when
        ThrowingCallable saving = () -> raProfileService
                .updateRaProfileRequestAttributesConfiguration(readAuthorityUuid(raProfile), readProfileUuid(raProfile),
                        x509Attributes);

        // then
        assertThatThrownBy(saving).isInstanceOf(CertificateTypesUnavailableException.class);
        assertThat(readStoredSet(raProfile)).isEmpty();
    }

    @Test
    void refusesRequestAttributes_whenTheRaProfileMovesToAnotherAuthorityDuringTheTypesLookup() throws Exception {
        // given
        RaProfile raProfile = newProfileWithAuthority("10", AttributeSetMergeMode.MERGE);
        RaProfile otherAuthorityProfile = newProfileWithAuthority("11", AttributeSetMergeMode.MERGE);
        when(authorityCertificateTypes.supportedTypes(raProfile.getUuid())).thenAnswer(invocation -> {
            RaProfile moving = raProfileRepository.findById(raProfile.getUuid()).orElseThrow();
            moving.setAuthorityInstanceReferenceUuid(otherAuthorityProfile.getAuthorityInstanceReferenceUuid());
            raProfileRepository.save(moving);
            return Set.of(CertificateType.X509);
        });
        DataAttributeV3 server = aMappedDataAttribute()
                .withUuid(UUID.randomUUID())
                .withName("server")
                .mappingRdn("2.5.4.3")
                .build();
        RaProfileCertificateRequestAttributesUpdateDto x509Attributes = updateWith(server);

        // when
        ThrowingCallable saving = () -> raProfileService
                .updateRaProfileRequestAttributesConfiguration(readAuthorityUuid(raProfile), readProfileUuid(raProfile),
                        x509Attributes);

        // then
        assertThatThrownBy(saving)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("changed at the same time");
        assertThat(readStoredSet(raProfile)).isEmpty();
    }

    @Test
    void withDisabledProfileThrowsNotFound() {
        // given
        RaProfile disabled = new RaProfile();
        disabled.setName("rp-disabled-" + UUID.randomUUID());
        disabled.setEnabled(false);
        SecuredUUID uuid = SecuredUUID.fromUUID(raProfileRepository.save(disabled).getUuid());

        // when / then
        assertThatThrownBy(() -> certificateService.getCsrGenerationAttributes(uuid))
                .isInstanceOf(NotFoundException.class);
    }

    @Test
    void withUnknownProfileThrowsNotFound() {
        // when / then
        assertThatThrownBy(() -> certificateService.getCsrGenerationAttributes(SecuredUUID.fromUUID(UUID.randomUUID())))
                .isInstanceOf(NotFoundException.class);
    }

    @Test
    void withProfileAndNothingProjectableAnywhereThrowsValidation() {
        // given: nothing configured on the profile and the default set edited down to an empty list
        RaProfile raProfile = newEnabledRaProfile();
        Setting defaultSet = new Setting();
        defaultSet.setSection(SettingsSection.PLATFORM);
        defaultSet.setCategory(SettingsSectionCategory.PLATFORM_CERTIFICATES.getCode());
        defaultSet.setName(DefaultRequestAttributeSet.SETTING_NAME);
        defaultSet.setValue(AttributeDefinitionUtils.serialize(List.of()));
        settingRepository.save(defaultSet);
        SecuredUUID uuid = SecuredUUID.fromUUID(raProfile.getUuid());

        // when / then: surfaced as ValidationException (HTTP 422) with an actionable message
        assertThatThrownBy(() -> certificateService.getCsrGenerationAttributes(uuid))
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("No projectable request attribute definitions");
    }

    @Test
    void withoutProfileReturnsTheBuiltInSeedWhileDefaultSetIsUnset() {
        // when
        List<BaseAttribute> result = certificateService.getCsrGenerationAttributes();

        // then: same attribute names as the historical fixed seed — the unscoped contract is preserved
        assertThat(result)
                .extracting(BaseAttribute::getName)
                .containsExactlyElementsOf(
                        DefaultRequestAttributeSet.seed().stream().map(BaseAttribute::getName).toList());
    }

    @Test
    void withoutProfileHonoursTheEditedDefaultSet() {
        // given: an admin-edited platform default set
        Setting defaultSet = new Setting();
        defaultSet.setSection(SettingsSection.PLATFORM);
        defaultSet.setCategory(SettingsSectionCategory.PLATFORM_CERTIFICATES.getCode());
        defaultSet.setName(DefaultRequestAttributeSet.SETTING_NAME);
        defaultSet.setValue(AttributeDefinitionUtils.serialize(List.of(def("d1", "server-fqdn"))));
        settingRepository.save(defaultSet);

        // when
        List<BaseAttribute> result = certificateService.getCsrGenerationAttributes();

        // then
        assertThat(result).extracting(BaseAttribute::getName).containsExactly("server-fqdn");
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private static RaProfileCertificateRequestAttributesUpdateDto updateWith(DataAttributeV3... definitions) {
        RaProfileCertificateRequestAttributesUpdateDto update = new RaProfileCertificateRequestAttributesUpdateDto();
        update.setRequestAttributes(List.of(definitions));
        update.setMergeMode(AttributeSetMergeMode.MERGE);
        return update;
    }

    private static SecuredParentUUID readAuthorityUuid(RaProfile raProfile) {
        return raProfile.getAuthorityInstanceReference().getSecuredParentUuid();
    }

    private static SecuredUUID readProfileUuid(RaProfile raProfile) {
        return raProfile.getSecuredUuid();
    }

    private List<BaseAttribute> readStoredSet(RaProfile raProfile) {
        return requestAttributeService.getStaticSet(raProfile);
    }
}
