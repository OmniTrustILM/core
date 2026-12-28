package com.otilm.core.signing.contentsigning.resolver;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.api.model.core.signing.SigningProtocol;
import com.otilm.core.model.signing.CertificatePurposeRequirements;
import com.otilm.core.model.signing.SigningCertificateBuilder;
import com.otilm.core.model.signing.SigningProfileModel;
import com.otilm.core.model.signing.SigningRecordPolicyModelBuilder;
import com.otilm.core.model.signing.resolved.ResolvedManagedContentSigningProfile;
import com.otilm.core.model.signing.resolved.ResolvedManagedScheme;
import com.otilm.core.model.signing.resolved.ResolvedStaticKeyManagedSigning;
import com.otilm.core.model.signing.scheme.StaticKeyManagedSigning;
import com.otilm.core.model.signing.workflow.ManagedContentSigningWorkflow;
import com.otilm.core.model.signing.workflow.ManagedTimestampingWorkflow;
import com.otilm.core.model.signing.workflow.SigningWorkflow;
import com.otilm.core.service.v2.ConnectorInternalService;
import com.otilm.core.signing.contentsigning.TimestampSourceResolver;
import com.otilm.core.signing.contentsigning.declaration.ContentSigningDeclarations;
import com.otilm.core.signing.contentsigning.formatting.ContentSigningFormattingDefinitions;
import com.otilm.core.signing.engine.error.SigningEngineException;
import com.otilm.core.signing.engine.error.SigningEngineFailure;
import com.otilm.core.signing.engine.resolver.ManagedSchemeResolver;
import com.otilm.core.signing.formatting.FormattingAttributeDefinitions;
import com.otilm.core.util.SignatureFamilyFixtures;
import com.otilm.core.util.builders.RequestAttributeV3Builder;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.CertificateTestData.DOCUMENT_SIGNING_OID;
import static com.otilm.core.util.builders.DataAttributeV3Builder.aDataAttribute;
import static com.otilm.core.util.builders.SignatureFamilyDeclarationDtoBuilder.aFamilyDeclaration;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

@ExtendWith(MockitoExtension.class)
class StaticKeyManagedContentSigningResolverTest {

    @Mock
    private ManagedSchemeResolver schemeResolver;
    @Mock
    private ConnectorInternalService connectorService;
    @Mock
    private TimestampSourceResolver timestampSourceResolver;
    @Mock
    private FormattingAttributeDefinitions formattingAttributeDefinitions;
    @Mock
    private ContentSigningDeclarations declarations;

    @InjectMocks
    private StaticKeyManagedContentSigningResolver resolver;

    private static final UUID PROFILE_UUID = UUID.fromString("99999999-9999-9999-9999-999999999999");
    private static final UUID FORMATTING_CONNECTOR_UUID = UUID.fromString("22222222-2222-2222-2222-222222222222");
    private static final RequestAttribute A_FORMAT_ATTRIBUTE = RequestAttributeV3Builder
            .aCustomAttribute()
            .withUuid("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
            .withName("format-attribute")
            .withStringContent("value")
            .build();
    private static final BaseAttribute A_FORMAT_ATTRIBUTE_DEFINITION = aDataAttribute()
            .withUuid(UUID.fromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"))
            .withName("format-attribute")
            .build();
    private static final ApiClientConnectorInfo CONNECTOR_INFO = mock(ApiClientConnectorInfo.class);

    @BeforeEach
    void stubTheFormatAttributeAndFamilyDeclaration() throws Exception {
        // lenient: tests that stop before the formatter or the declaration leave them unread
        lenient()
                .when(formattingAttributeDefinitions.forContentSigning(any(), any()))
                .thenReturn(new ContentSigningFormattingDefinitions(List.of(A_FORMAT_ATTRIBUTE_DEFINITION), List.of()));
        lenient()
                .when(declarations.family(any(), any()))
                .thenAnswer(invocation -> Optional.of(aFamilyDeclaration(invocation.getArgument(1)).build()));
    }

    @Test
    void supportsOnlyManagedContentSigningWorkflows() {
        // given / when / then
        assertThat(resolver.supports(aManagedContentSigningProfile())).isTrue();
        assertThat(resolver.supports(aManagedTimestampingProfile())).isFalse();
    }

    @Test
    void resolvesTheSchemeAndTheFormattingConnector() throws Exception {
        // given
        ResolvedManagedScheme resolvedScheme = givenSchemeResolutionSucceeds();
        SigningProfileModel<?, ?> model = aManagedContentSigningProfile();
        given(connectorService.getConnectorForApiClient(FORMATTING_CONNECTOR_UUID)).willReturn(CONNECTOR_INFO);

        // when
        ResolvedManagedContentSigningProfile resolved = (ResolvedManagedContentSigningProfile) resolver.resolve(model);

        // then
        assertThat(resolved.signatureFormattingConnector()).isSameAs(CONNECTOR_INFO);
        assertThat(resolved.resolvedScheme()).isSameAs(resolvedScheme);
        assertThat(resolved.signatureFormattingConnectorAttributes()).containsExactly(A_FORMAT_ATTRIBUTE);
        verify(schemeResolver).resolve("cs-profile", model.signingScheme());
    }

    @Test
    void mapsAllProfileFieldsOntoTheResolvedProfile_whenTheProfileIsManagedContentSigning() throws Exception {
        // given
        givenSchemeResolutionSucceeds();
        given(connectorService.getConnectorForApiClient(FORMATTING_CONNECTOR_UUID)).willReturn(CONNECTOR_INFO);

        // when
        ResolvedManagedContentSigningProfile resolved = (ResolvedManagedContentSigningProfile) resolver
                .resolve(aManagedContentSigningProfile());

        // then
        assertThat(resolved.uuid()).isEqualTo(PROFILE_UUID);
        assertThat(resolved.name()).isEqualTo("cs-profile");
        assertThat(resolved.description()).isEqualTo("a description");
        assertThat(resolved.version()).isEqualTo(1);
        assertThat(resolved.enabled()).isTrue();
        assertThat(resolved.enabledProtocols()).containsExactly(SigningProtocol.TSP);
        assertThat(resolved.workflowType()).isEqualTo(SigningWorkflowType.DOCUMENT_SIGNING);
    }

    @Test
    void carriesTheCertificatePurposeConstraintsOntoTheResolvedProfile_whenTheWorkflowSetsThem() throws Exception {
        // given
        givenSchemeResolutionSucceeds();
        given(connectorService.getConnectorForApiClient(FORMATTING_CONNECTOR_UUID)).willReturn(CONNECTOR_INFO);
        CertificatePurposeRequirements purpose = new CertificatePurposeRequirements(true, Set.of(DOCUMENT_SIGNING_OID));

        // when
        ResolvedManagedContentSigningProfile resolved = (ResolvedManagedContentSigningProfile) resolver
                .resolve(aProfile(new ManagedContentSigningWorkflow(SigningWorkflowType.DOCUMENT_SIGNING,
                        FORMATTING_CONNECTOR_UUID, List.of(A_FORMAT_ATTRIBUTE), SignatureFamilyFixtures.CADES,
                        SignatureLevel.SIGNED, null, purpose, Set.of())));

        // then
        assertThat(resolved.certificatePurpose()).isEqualTo(purpose);
    }

    @Test
    void reportsAMissingFormattingConnectorAsMisconfiguration() throws Exception {
        // given
        givenSchemeResolutionSucceeds();
        given(connectorService.getConnectorForApiClient(FORMATTING_CONNECTOR_UUID))
                .willThrow(new NotFoundException("connector", FORMATTING_CONNECTOR_UUID));

        // when / then
        assertThatThrownBy(() -> resolver.resolve(aManagedContentSigningProfile()))
                .isInstanceOf(SigningEngineException.class)
                .satisfies(e -> assertThat(((SigningEngineException) e).failure())
                        .isEqualTo(SigningEngineFailure.MISCONFIGURED));
    }

    @Test
    void reportsMisconfiguration_whenTheConnectorNoLongerDeclaresTheFamily() throws Exception {
        // given
        givenSchemeResolutionSucceeds();
        given(connectorService.getConnectorForApiClient(FORMATTING_CONNECTOR_UUID)).willReturn(CONNECTOR_INFO);
        given(declarations.family(FORMATTING_CONNECTOR_UUID, SignatureFamilyFixtures.CADES))
                .willReturn(Optional.empty());

        // when
        ThrowingCallable resolve = () -> resolver.resolve(aManagedContentSigningProfile());

        // then
        assertThatThrownBy(resolve).isInstanceOfSatisfying(SigningEngineException.class, e -> {
            assertThat(e.failure()).isEqualTo(SigningEngineFailure.MISCONFIGURED);
            assertThat(e.operatorMessage()).contains("cades");
        });
    }

    @Test
    void reportsMisconfiguration_whenTheConnectorMovedTheFamilyToAnotherWorkflowType() throws Exception {
        // given
        givenSchemeResolutionSucceeds();
        given(connectorService.getConnectorForApiClient(FORMATTING_CONNECTOR_UUID)).willReturn(CONNECTOR_INFO);
        given(declarations.family(FORMATTING_CONNECTOR_UUID, SignatureFamilyFixtures.CADES))
                .willReturn(Optional
                        .of(aFamilyDeclaration(SignatureFamilyFixtures.CADES)
                                .withWorkflowType(SigningWorkflowType.CUSTOM_SIGNING)
                                .build()));

        // when
        ThrowingCallable resolve = () -> resolver.resolve(aManagedContentSigningProfile());

        // then
        assertThatThrownBy(resolve).isInstanceOfSatisfying(SigningEngineException.class, e -> {
            assertThat(e.failure()).isEqualTo(SigningEngineFailure.MISCONFIGURED);
            assertThat(e.operatorMessage()).contains("custom_signing", "document_signing");
        });
    }

    @Test
    void propagatesSigningEngineException_whenSchemeResolutionFails() throws Exception {
        // given — scheme resolution (certificate, key items, chain) is delegated to ManagedSchemeResolver
        SigningEngineException schemeFailure = new SigningEngineException(SigningEngineFailure.MISCONFIGURED,
                "unsupported scheme", "The system is misconfigured.");
        given(schemeResolver.resolve(any(), any())).willThrow(schemeFailure);

        // when / then
        assertThatThrownBy(() -> resolver.resolve(aManagedContentSigningProfile())).isSameAs(schemeFailure);
    }

    // ── level-ladder and timestamp-source resolution ────────────────────────────

    @Nested
    class LevelLadderResolution {

        @BeforeEach
        void stubHappyPathCollaborators() throws Exception {
            // lenient: not every test in this group needs both collaborators stubbed
            lenient()
                    .when(schemeResolver.resolve(any(), any()))
                    .thenReturn(new ResolvedStaticKeyManagedSigning(SigningCertificateBuilder.valid(), List.of(), null,
                            List.of()));
            lenient().when(connectorService.getConnectorForApiClient(any())).thenReturn(CONNECTOR_INFO);
        }

        @Test
        void resolvesFamilyLevelAndTimestampSource_whenProfileIsTimestamped() throws Exception {
            // given
            UUID timestampSourceUuid = UUID.fromString("44444444-4444-4444-4444-444444444444");
            SigningProfileModel<?, ?> model = aManagedContentSigningProfile(SignatureFamilyFixtures.PADES,
                    SignatureLevel.TIMESTAMPED, timestampSourceUuid);
            given(timestampSourceResolver.profileNameFor(timestampSourceUuid)).willReturn("internal-tsa");

            // when
            ResolvedManagedContentSigningProfile resolved = (ResolvedManagedContentSigningProfile) resolver
                    .resolve(model);

            // then
            assertThat(resolved.family()).isEqualTo(SignatureFamilyFixtures.PADES);
            assertThat(resolved.level()).isEqualTo(SignatureLevel.TIMESTAMPED);
            assertThat(resolved.timestampSourceProfileName()).isEqualTo("internal-tsa");
        }

        @Test
        void leavesTimestampSourceUnresolved_whenProfileIsSignedOnly() throws Exception {
            // given
            SigningProfileModel<?, ?> model = aManagedContentSigningProfile(SignatureFamilyFixtures.CADES,
                    SignatureLevel.SIGNED, null);

            // when
            ResolvedManagedContentSigningProfile resolved = (ResolvedManagedContentSigningProfile) resolver
                    .resolve(model);

            // then
            assertThat(resolved.timestampSourceProfileName()).isNull();
            verifyNoInteractions(timestampSourceResolver);
        }

    }

    // ── fixtures ──────────────────────────────────────────────────────────────

    private ResolvedManagedScheme givenSchemeResolutionSucceeds() throws Exception {
        ResolvedManagedScheme resolvedScheme = new ResolvedStaticKeyManagedSigning(SigningCertificateBuilder.valid(),
                List.of(), null, List.of());
        given(schemeResolver.resolve(any(), any())).willReturn(resolvedScheme);
        return resolvedScheme;
    }

    private static SigningProfileModel<?, ?> aManagedContentSigningProfile() {
        return aManagedContentSigningProfile(SignatureFamilyFixtures.CADES, SignatureLevel.SIGNED, null);
    }

    private static SigningProfileModel<?, ?> aManagedContentSigningProfile(String family, SignatureLevel level,
            UUID timestampSourceProfileUuid) {
        return aProfile(new ManagedContentSigningWorkflow(SigningWorkflowType.DOCUMENT_SIGNING,
                FORMATTING_CONNECTOR_UUID, List.of(A_FORMAT_ATTRIBUTE), family, level, timestampSourceProfileUuid,
                CertificatePurposeRequirements.NONE, Set.of()));
    }

    private static SigningProfileModel<?, ?> aManagedTimestampingProfile() {
        return aProfile(new ManagedTimestampingWorkflow(FORMATTING_CONNECTOR_UUID, List.of(), Boolean.TRUE, null,
                "1.2.3.4.5", List.of(), List.of(), Boolean.FALSE));
    }

    private static SigningProfileModel<?, ?> aProfile(SigningWorkflow workflow) {
        return new SigningProfileModel<>(PROFILE_UUID, "cs-profile", "a description", 1, true,
                List.of(SigningProtocol.TSP), UUID.fromString("88888888-8888-8888-8888-888888888888"), workflow,
                new StaticKeyManagedSigning(UUID.randomUUID(), List.of()),
                SigningRecordPolicyModelBuilder.notRecording().build());
    }
}
