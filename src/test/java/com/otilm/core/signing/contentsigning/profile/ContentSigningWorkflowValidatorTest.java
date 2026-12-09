package com.otilm.core.signing.contentsigning.profile;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.connector.v2.ConnectorInterface;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.client.signing.profile.record.SigningRecordPersistenceMode;
import com.otilm.api.model.client.signing.profile.scheme.ManagedSigningType;
import com.otilm.api.model.client.signing.profile.scheme.SigningScheme;
import com.otilm.api.model.client.signing.profile.workflow.ContentSigningWorkflowRequestDto;
import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.client.signing.profile.workflow.timestamp.InternalTimestampSourceRequestDto;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFamilyDeclarationDto;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.ConnectorInterfaceEntity;
import com.otilm.core.dao.entity.signing.SigningProfile;
import com.otilm.core.dao.entity.signing.SigningProfileVersion;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.dao.repository.signing.SigningProfileVersionRepository;
import com.otilm.core.signing.contentsigning.declaration.ContentSigningDeclarations;
import com.otilm.core.util.SignatureFamilyFixtures;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.builders.ConnectorBuilder.aConnector;
import static com.otilm.core.util.builders.SignatureFamilyDeclarationDtoBuilder.aFamilyDeclaration;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ContentSigningWorkflowValidatorTest {

    private static final SignatureAlgorithm SIGNATURE_ALGORITHM = SignatureAlgorithm.SHA256_WITH_RSA;

    @Mock
    SigningProfileVersionRepository versionRepository;

    @Mock
    ContentSigningDeclarations declarations;

    @Mock
    ConnectorInterfaceRepository connectorInterfaceRepository;

    @Mock
    TimestampSourceSignatureAlgorithm timestampSourceSignatureAlgorithm;

    ContentSigningWorkflowValidator validator;

    @BeforeEach
    void createValidator() {
        validator = new ContentSigningWorkflowValidator(versionRepository, declarations, connectorInterfaceRepository,
                timestampSourceSignatureAlgorithm);
    }

    @Nested
    class FamilyAndLevel {

        @Test
        void accepts_whenTheConnectorServesTheFamilyAtTheLevel() {
            // given: a PAdES connector that reaches TIMESTAMPED, and a compliant TSA profile
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED);
            UUID tsaProfileUuid = UUID.randomUUID();
            stubTimestampingProfile(tsaProfileUuid, SigningRecordPersistenceMode.DEFERRED_DURABLE, true);

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED, tsaProfileUuid),
                            connector, SIGNATURE_ALGORITHM, null);

            // then
            assertThatCode(validate).doesNotThrowAnyException();
        }

        @Test
        void rejects_whenTheConnectorServesOnlyTimestamping() {
            // given
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.SIGNED);
            var timestampingOnly = createFormattingInterface("v1", FeatureFlag.TIMESTAMPING);
            stubFormattingInterfaces(connector, timestampingOnly);

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.SIGNED, null), connector,
                            SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("requires the 'contentSigning' feature on signatureFormatting v2");
        }

        @Test
        void accepts_whenTheConnectorDeclaresAFamilyThePlatformDoesNotKnow() {
            // given
            var connectorDefinedFamily = "mrtd";
            Connector connector = connectorDeclaring(connectorDefinedFamily, SignatureLevel.SIGNED);

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(connectorDefinedFamily, SignatureLevel.SIGNED, null), connector,
                            SIGNATURE_ALGORITHM, null);

            // then
            assertThatCode(validate).doesNotThrowAnyException();
        }

        @Test
        void rejects_whenTheConnectorDoesNotServeTheProfilesFamily() {
            // given: the connector declares XAdES, the profile is PAdES
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.XADES, SignatureLevel.SIGNED);

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.SIGNED, null), connector,
                            SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("does not declare the pades family");
        }

        @Test
        void rejects_whenTheLevelIsAboveTheConnectorsDeclaredLevels() {
            // given: the connector declares PAdES only up to SIGNED
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.SIGNED);
            UUID tsaProfileUuid = UUID.randomUUID();

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED, tsaProfileUuid),
                            connector, SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate).isInstanceOf(ValidationException.class).hasMessageContaining("TIMESTAMPED");
        }

        @Test
        void accepts_whenASignedOnlyProfileHasNoTimestampSource() {
            // given: SIGNED embeds no timestamp
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.SIGNED);

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.SIGNED, null), connector,
                            SIGNATURE_ALGORITHM, null);

            // then
            assertThatCode(validate).doesNotThrowAnyException();
        }

        @Test
        void rejects_whenTheEngineCannotExecuteLongTerm() {
            // given: a connector that declares LONG_TERM
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.LONG_TERM);
            UUID tsaProfileUuid = UUID.randomUUID();

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.LONG_TERM, tsaProfileUuid),
                            connector, SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("LONG_TERM is not available yet")
                    .hasMessageContaining("TIMESTAMPED");
        }

        @Test
        void rejects_whenLongTermIsAboveTheConnectorsDeclaredLevels() {
            // given: the connector reaches TIMESTAMPED but not LONG_TERM
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED);
            UUID tsaProfileUuid = UUID.randomUUID();

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.LONG_TERM, tsaProfileUuid),
                            connector, SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("does not reach level LONG_TERM");
        }

        @Test
        void rejects_whenTheEngineCannotExecuteArchival() {
            // given: a connector that declares every level, including ARCHIVAL
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.ARCHIVAL);
            UUID tsaProfileUuid = UUID.randomUUID();

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.ARCHIVAL, tsaProfileUuid),
                            connector, SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("ARCHIVAL is not available yet");
        }

        @Test
        void rejects_whenArchivalIsAboveTheConnectorsDeclaredLevels() {
            // given: the connector reaches LONG_TERM but not ARCHIVAL
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.LONG_TERM);
            UUID tsaProfileUuid = UUID.randomUUID();

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.ARCHIVAL, tsaProfileUuid),
                            connector, SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("does not reach level ARCHIVAL");
        }

        @Test
        void rejects_whenNoFamilyIsGiven() {
            // given
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.SIGNED);

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(null, SignatureLevel.SIGNED, null), connector, SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate).isInstanceOf(ValidationException.class).hasMessageContaining("family");
        }

        @Test
        void rejects_whenNoLevelIsGiven() {
            // given
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.SIGNED);

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, null, null), connector, SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("level is required");
        }
    }

    // ── FamilyRestrictions ───────────────────────────────────────────────────

    @Nested
    class FamilyRestrictions {

        @Test
        void rejects_whenTheFamilyListsOnlyOtherAlgorithms() {
            // given
            var listedAlgorithm = SignatureAlgorithm.SHA512_WITH_RSA;
            Connector connector = connectorDeclaring(aFamilyDeclaration(SignatureFamilyFixtures.PADES)
                    .withHighestLevel(SignatureLevel.SIGNED)
                    .withSignatureAlgorithms(Set.of(listedAlgorithm))
                    .build());

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.SIGNED, null), connector,
                            SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(SIGNATURE_ALGORITHM.getCode())
                    .hasMessageContaining(listedAlgorithm.getCode());
        }

        @Test
        void accepts_whenTheFamilyListsTheAlgorithm() {
            // given
            Connector connector = connectorDeclaring(aFamilyDeclaration(SignatureFamilyFixtures.PADES)
                    .withHighestLevel(SignatureLevel.SIGNED)
                    .withSignatureAlgorithms(Set.of(SignatureAlgorithm.SHA512_WITH_RSA, SIGNATURE_ALGORITHM))
                    .build());

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.SIGNED, null), connector,
                            SIGNATURE_ALGORITHM, null);

            // then
            assertThatCode(validate).doesNotThrowAnyException();
        }

        @Test
        void accepts_whenTheFamilyListsNoAlgorithms() {
            // given — the declaration leaves signatureAlgorithms absent
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.SIGNED);

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.SIGNED, null), connector,
                            SIGNATURE_ALGORITHM, null);

            // then
            assertThatCode(validate).doesNotThrowAnyException();
        }
    }

    @Nested
    class TimestampSourceCoherence {

        @Test
        void rejects_whenNoTimestampSourceIsGivenFromTimestampedUpwards() {
            // given
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED);

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED, null), connector,
                            SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("timestamp source is required");
        }

        @Test
        void refuses_whenASignedOnlyProfileNamesATimestampSource() {
            // given
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.SIGNED);

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.SIGNED, UUID.randomUUID()),
                            connector, SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("embeds no timestamp");
        }
    }

    @Nested
    class ReferencedTimestampingProfile {

        @Test
        void refuses_whenTheReferencedProfileIsNotTimestamping() {
            // given
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED);
            UUID referenced = UUID.randomUUID();
            SigningProfileVersion version = timestampingVersion(SigningRecordPersistenceMode.IMMEDIATE, true);
            version.setWorkflowType(SigningWorkflowType.CONTENT_SIGNING);
            when(versionRepository.findLatestByProfileUuid(referenced)).thenReturn(Optional.of(version));

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED, referenced), connector,
                            SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate).isInstanceOf(ValidationException.class).hasMessageContaining("TIMESTAMPING");
        }

        @Test
        void refuses_whenTheReferencedProfileIsNotManaged() {
            // given: a delegated signer is not an ILM-managed TSA
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED);
            UUID referenced = UUID.randomUUID();
            SigningProfileVersion version = timestampingVersion(SigningRecordPersistenceMode.DEFERRED_DURABLE, true);
            version.setSigningScheme(SigningScheme.DELEGATED);
            when(versionRepository.findLatestByProfileUuid(referenced)).thenReturn(Optional.of(version));

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED, referenced), connector,
                            SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("not ILM-managed");
        }

        @Test
        void accepts_whenTheReferencedProfileRecordsNothing() {
            // given
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED);
            UUID recordingOff = UUID.randomUUID();
            stubTimestampingProfile(recordingOff, SigningRecordPersistenceMode.DEFERRED_DURABLE, false);

            // when
            Throwable thrown = catchThrowable(() -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED, recordingOff),
                            connector, SIGNATURE_ALGORITHM, null));

            // then
            assertThat(thrown).isNull();
        }

        @Test
        void accepts_whenTheReferencedProfileRecordsOnABestEffortBasis() {
            // given
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED);
            UUID bestEffortRecording = UUID.randomUUID();
            stubTimestampingProfile(bestEffortRecording, SigningRecordPersistenceMode.BEST_EFFORT, true);

            // when
            Throwable thrown = catchThrowable(() -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED, bestEffortRecording),
                            connector, SIGNATURE_ALGORITHM, null));

            // then
            assertThat(thrown).isNull();
        }

        @Test
        void refuses_whenTheReferencedProfileIsNotStaticKeyManaged() {
            // given: a one-time-key TSA profile, which the scheme resolver cannot resolve
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED);
            UUID referenced = UUID.randomUUID();
            SigningProfileVersion version = timestampingVersion(SigningRecordPersistenceMode.DEFERRED_DURABLE, true);
            version.setManagedSigningType(ManagedSigningType.ONE_TIME_KEY);
            when(versionRepository.findLatestByProfileUuid(referenced)).thenReturn(Optional.of(version));

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED, referenced), connector,
                            SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate).isInstanceOf(ValidationException.class).hasMessageContaining("ONE_TIME_KEY");
        }

        @Test
        void refuses_whenTheReferencedProfileIsDisabled() {
            // given
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED);
            UUID referenced = UUID.randomUUID();
            SigningProfileVersion version = timestampingVersion(SigningRecordPersistenceMode.IMMEDIATE, true);
            version.getSigningProfile().setEnabled(false);
            when(versionRepository.findLatestByProfileUuid(referenced)).thenReturn(Optional.of(version));

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED, referenced), connector,
                            SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate).isInstanceOf(ValidationException.class).hasMessageContaining("disabled");
        }

        @ParameterizedTest
        @NullSource
        @ValueSource(strings = {" "})
        void refuses_whenTheReferencedProfileHasNoDefaultPolicyId(String missingDefaultPolicyId) {
            // given: content signing names no policy in its timestamp request, so only the default can apply
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED);
            UUID referenced = UUID.randomUUID();
            SigningProfileVersion version = timestampingVersion(SigningRecordPersistenceMode.IMMEDIATE, true);
            version.setDefaultPolicyId(missingDefaultPolicyId);
            when(versionRepository.findLatestByProfileUuid(referenced)).thenReturn(Optional.of(version));

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED, referenced), connector,
                            SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("default policy ID");
        }

        @Test
        void refuses_whenTheProfileNamesItselfAsItsTimestampSource() {
            // given: an edit that repoints the profile's timestamp source at the profile being written
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED);
            UUID targetProfileUuid = UUID.randomUUID();

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED, targetProfileUuid),
                            connector, SIGNATURE_ALGORITHM, targetProfileUuid);

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("cannot name itself");
        }

        @Test
        void refuses_whenTheReferencedProfileDoesNotExist() {
            // given
            Connector connector = connectorDeclaring(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED);
            UUID referenced = UUID.randomUUID();
            when(versionRepository.findLatestByProfileUuid(referenced)).thenReturn(Optional.empty());

            // when
            ThrowingCallable validate = () -> validator
                    .validate(request(SignatureFamilyFixtures.PADES, SignatureLevel.TIMESTAMPED, referenced), connector,
                            SIGNATURE_ALGORITHM, null);

            // then
            assertThatThrownBy(validate).isInstanceOf(ValidationException.class).hasMessageContaining("does not exist");
        }
    }

    private static ContentSigningWorkflowRequestDto request(String family, SignatureLevel level,
            UUID timestampSourceUuid) {
        ContentSigningWorkflowRequestDto dto = new ContentSigningWorkflowRequestDto();
        dto.setSignatureFormattingConnectorUuid(UUID.randomUUID());
        dto.setFamily(family);
        dto.setLevel(level);
        if (timestampSourceUuid != null) {
            dto.setTimestampSource(new InternalTimestampSourceRequestDto(timestampSourceUuid));
        }
        return dto;
    }

    private Connector connectorDeclaring(String family, SignatureLevel highestLevel) {
        return connectorDeclaring(aFamilyDeclaration(family).withHighestLevel(highestLevel).build());
    }

    /**
     * The connector serves content signing on signatureFormatting v2, through lenient stubs. Some tests refuse the
     * workflow before it consults the connector.
     */
    private Connector connectorDeclaring(SignatureFamilyDeclarationDto declared) {
        Connector connector = aConnector().build();
        lenient().when(declarations.family(connector.getUuid(), declared.getCode())).thenReturn(Optional.of(declared));
        stubFormattingInterfaces(connector, createFormattingInterface("v2", FeatureFlag.CONTENT_SIGNING));
        return connector;
    }

    private void stubFormattingInterfaces(Connector connector, ConnectorInterfaceEntity... interfaces) {
        lenient()
                .when(connectorInterfaceRepository
                        .findByConnectorUuidAndInterfaceCode(connector.getUuid(),
                                ConnectorInterface.SIGNATURE_FORMATTING))
                .thenReturn(List.of(interfaces));
    }

    private static ConnectorInterfaceEntity createFormattingInterface(String version, FeatureFlag feature) {
        ConnectorInterfaceEntity formatting = new ConnectorInterfaceEntity();
        formatting.setInterfaceCode(ConnectorInterface.SIGNATURE_FORMATTING);
        formatting.setVersion(version);
        formatting.setFeatures(List.of(feature));
        return formatting;
    }

    private void stubTimestampingProfile(UUID profileUuid, SigningRecordPersistenceMode mode, boolean recording) {
        when(versionRepository.findLatestByProfileUuid(profileUuid))
                .thenReturn(Optional.of(timestampingVersion(mode, recording)));
    }

    private static SigningProfileVersion timestampingVersion(SigningRecordPersistenceMode mode, boolean recording) {
        SigningProfile profile = new SigningProfile();
        profile.setEnabled(true);
        SigningProfileVersion version = new SigningProfileVersion();
        version.setSigningProfile(profile);
        version.setDefaultPolicyId("1.2.3.4.1");
        version.setWorkflowType(SigningWorkflowType.TIMESTAMPING);
        version.setSigningScheme(SigningScheme.MANAGED);
        version.setManagedSigningType(ManagedSigningType.STATIC_KEY);
        version.setPersistenceMode(mode);
        version.setRecordingEnabled(recording);
        return version;
    }
}
