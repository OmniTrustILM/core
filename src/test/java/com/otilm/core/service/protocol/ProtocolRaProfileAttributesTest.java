package com.otilm.core.service.protocol;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.type.AuthorityCertificateTypes;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.events.transaction.TransactionHandler;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.RaProfileInternalService;
import com.otilm.core.service.v2.ExtendedAttributeService;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.builders.RequestAttributeV3Builder.aDataAttributeValue;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ProtocolRaProfileAttributesTest {

    @Mock
    private ExtendedAttributeService extendedAttributeService;

    @Mock
    private AttributeEngine attributeEngine;

    @Mock
    private RaProfileInternalService raProfileService;

    @Mock
    private RaProfileRepository raProfileRepository;

    @Mock
    private AuthorityCertificateTypes authorityCertificateTypes;

    @Mock
    private TransactionHandler transactionHandler;

    @InjectMocks
    private ProtocolRaProfileAttributes raProfileAttributes;

    // ── ConnectorUuid ────────────────────────────────────────────────────────

    @Nested
    class ConnectorUuid {

        @Test
        void returnsConnectorOfTheAuthority() {
            // given
            var connectorOfTheAuthority = UUID.randomUUID();
            RaProfile raProfile = createRaProfileOnConnector(connectorOfTheAuthority);

            // when
            UUID connectorUuid = ProtocolRaProfileAttributes.connectorUuid(raProfile);

            // then
            assertThat(connectorUuid).isEqualTo(connectorOfTheAuthority);
        }

        @Test
        void returnsNull_whenRaProfileHasNoAuthority() {
            // given
            RaProfile raProfileWithoutAuthority = new RaProfile();

            // when
            UUID connectorUuid = ProtocolRaProfileAttributes.connectorUuid(raProfileWithoutAuthority);

            // then
            assertThat(connectorUuid).isNull();
        }

        @Test
        void returnsNull_whenThereIsNoRaProfile() {
            // given — a protocol profile without a default RA Profile

            // when
            UUID connectorUuid = ProtocolRaProfileAttributes.connectorUuid(null);

            // then
            assertThat(connectorUuid).isNull();
        }
    }

    // ── CheckDefaultRaProfile ────────────────────────────────────────────────

    @Nested
    class CheckDefaultRaProfile {

        @ParameterizedTest
        @NullAndEmptySource
        void asksNothing_whenRequestNamesNoRaProfile(String noRaProfile) throws Exception {
            // given
            List<RequestAttribute> noAttributes = List.of();

            // when
            raProfileAttributes.checkDefaultRaProfile(noRaProfile, noAttributes, noAttributes);

            // then
            verifyNoInteractions(raProfileService, authorityCertificateTypes, extendedAttributeService);
        }

        @Test
        void validatesIssueAttributesAgainstTheConnector() throws Exception {
            // given
            RaProfile raProfile = stubRaProfileOnConnector();
            List<RequestAttribute> issueAttributes = List.of(createAttribute());

            // when
            raProfileAttributes.checkDefaultRaProfile(raProfile.getUuid().toString(), issueAttributes);

            // then
            verify(authorityCertificateTypes).requireX509ForProtocol(raProfile);
            verify(extendedAttributeService).mergeAndValidateIssueAttributes(raProfile, issueAttributes);
            verifyNoMoreInteractions(extendedAttributeService);
        }

        @Test
        void validatesRevokeAttributesAgainstTheConnector_whenProtocolKeepsThem() throws Exception {
            // given
            RaProfile raProfile = stubRaProfileOnConnector();
            List<RequestAttribute> revokeAttributes = List.of(createAttribute());

            // when
            raProfileAttributes.checkDefaultRaProfile(raProfile.getUuid().toString(), List.of(), revokeAttributes);

            // then
            verify(extendedAttributeService).mergeAndValidateRevokeAttributes(raProfile, revokeAttributes);
        }

        @Test
        void throwsNotFound_whenCallerCannotLoadTheRaProfile() throws Exception {
            // given
            var raProfileUuid = UUID.randomUUID();
            runTransactionsInline();
            when(raProfileService.getRaProfileEntity(any(SecuredUUID.class)))
                    .thenThrow(new NotFoundException(RaProfile.class, raProfileUuid));

            // when
            ThrowingCallable check = () -> raProfileAttributes
                    .checkDefaultRaProfile(raProfileUuid.toString(), List.of());

            // then
            assertThatThrownBy(check).isInstanceOf(NotFoundException.class);
            verifyNoInteractions(authorityCertificateTypes, extendedAttributeService);
        }

        // ── Helpers ──────────────────────────────────────────────────────────

        private RaProfile stubRaProfileOnConnector() {
            RaProfile raProfile = createRaProfileOnConnector(UUID.randomUUID());
            raProfile.setUuid(UUID.randomUUID());
            runTransactionsInline();
            when(raProfileRepository.findWithAuthorityByUuid(raProfile.getUuid())).thenReturn(Optional.of(raProfile));
            return raProfile;
        }

        private void runTransactionsInline() {
            when(transactionHandler.runInTransaction(any()))
                    .thenAnswer(invocation -> invocation.<Supplier<Object>>getArgument(0).get());
        }
    }

    // ── DeleteStoredAttributes ───────────────────────────────────────────────

    @Nested
    class DeleteStoredAttributes {

        @Test
        void deletesIssueAndRevokeAttributesOfThePreviousConnector() {
            // given
            var previousConnector = UUID.randomUUID();
            var profileUuid = UUID.randomUUID();
            RaProfile previousRaProfile = createRaProfileOnConnector(previousConnector);

            // when
            raProfileAttributes.deleteStoredAttributes(Resource.CMP_PROFILE, profileUuid, previousRaProfile);

            // then
            ArgumentCaptor<ObjectAttributeContentInfo> deleted = ArgumentCaptor
                    .forClass(ObjectAttributeContentInfo.class);
            verify(attributeEngine, times(2))
                    .deleteOperationObjectAttributesContent(eq(AttributeType.DATA), deleted.capture());
            assertThat(deleted.getAllValues())
                    .extracting(ObjectAttributeContentInfo::connectorUuid, ObjectAttributeContentInfo::operation)
                    .containsExactly(tuple(previousConnector, AttributeOperation.CERTIFICATE_ISSUE),
                            tuple(previousConnector, AttributeOperation.CERTIFICATE_REVOKE));
        }

        @Test
        void deletesEveryDataAttribute_whenPreviousRaProfileHasNoAuthority() {
            // given
            var profileUuid = UUID.randomUUID();
            RaProfile raProfileWithoutAuthority = new RaProfile();

            // when
            raProfileAttributes.deleteStoredAttributes(Resource.CMP_PROFILE, profileUuid, raProfileWithoutAuthority);

            // then
            verify(attributeEngine)
                    .deleteObjectAttributeContentByType(AttributeType.DATA, Resource.CMP_PROFILE, profileUuid);
        }

        @Test
        void deletesNothing_whenThereWasNoRaProfile() {
            // given — a profile that had no default RA Profile

            // when
            raProfileAttributes.deleteStoredAttributes(Resource.CMP_PROFILE, UUID.randomUUID(), null);

            // then
            verifyNoInteractions(attributeEngine);
        }
    }

    // ── DeleteAttributesOfDetachedRaProfile ──────────────────────────────────

    @Nested
    class DeleteAttributesOfDetachedRaProfile {

        @Test
        void deletesEveryDataAttribute_whenPreviousRaProfileHasNoAuthority() {
            // given
            var profileUuid = UUID.randomUUID();
            RaProfile raProfileWithoutAuthority = new RaProfile();

            // when
            raProfileAttributes
                    .deleteAttributesOfDetachedRaProfile(Resource.SCEP_PROFILE, profileUuid, raProfileWithoutAuthority);

            // then
            verify(attributeEngine)
                    .deleteObjectAttributeContentByType(AttributeType.DATA, Resource.SCEP_PROFILE, profileUuid);
        }

        @Test
        void deletesNothing_whenPreviousRaProfileIsOnAConnector() {
            // given
            RaProfile raProfileOnConnector = createRaProfileOnConnector(UUID.randomUUID());

            // when
            raProfileAttributes
                    .deleteAttributesOfDetachedRaProfile(Resource.SCEP_PROFILE, UUID.randomUUID(),
                            raProfileOnConnector);

            // then
            verifyNoInteractions(attributeEngine);
        }
    }

    // ── ValidateIssueAttributes ──────────────────────────────────────────────

    @Nested
    class ValidateIssueAttributes {

        @Test
        void validatesAgainstTheConnector_whenAuthorityHasOne() throws Exception {
            // given
            RaProfile raProfile = createRaProfileOnConnector(UUID.randomUUID());
            List<RequestAttribute> issueAttributes = List.of(createAttribute());

            // when
            raProfileAttributes.validateIssueAttributes(raProfile, issueAttributes);

            // then
            verify(extendedAttributeService).mergeAndValidateIssueAttributes(raProfile, issueAttributes);
        }

        @ParameterizedTest
        @NullAndEmptySource
        void acceptsRaProfileWithoutAuthority_whenNoAttributesAreSent(List<RequestAttribute> noAttributes)
                throws Exception {
            // given
            RaProfile raProfileWithoutAuthority = new RaProfile();

            // when
            raProfileAttributes.validateIssueAttributes(raProfileWithoutAuthority, noAttributes);

            // then
            verifyNoInteractions(extendedAttributeService);
        }

        @Test
        void rejectsAttributes_whenRaProfileHasNoAuthority() {
            // given
            RaProfile raProfileWithoutAuthority = new RaProfile();
            List<RequestAttribute> issueAttributes = List.of(createAttribute());

            // when
            ThrowingCallable validate = () -> raProfileAttributes
                    .validateIssueAttributes(raProfileWithoutAuthority, issueAttributes);

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("Issue certificate attributes");
            verifyNoInteractions(extendedAttributeService);
        }
    }

    // ── ValidateRevokeAttributes ─────────────────────────────────────────────

    @Nested
    class ValidateRevokeAttributes {

        @Test
        void validatesAgainstTheConnector_whenAuthorityHasOne() throws Exception {
            // given
            RaProfile raProfile = createRaProfileOnConnector(UUID.randomUUID());
            List<RequestAttribute> revokeAttributes = List.of(createAttribute());

            // when
            raProfileAttributes.validateRevokeAttributes(raProfile, revokeAttributes);

            // then
            verify(extendedAttributeService).mergeAndValidateRevokeAttributes(raProfile, revokeAttributes);
        }

        @ParameterizedTest
        @NullAndEmptySource
        void acceptsRaProfileWithoutAuthority_whenNoAttributesAreSent(List<RequestAttribute> noAttributes)
                throws Exception {
            // given
            RaProfile raProfileWithoutAuthority = new RaProfile();

            // when
            raProfileAttributes.validateRevokeAttributes(raProfileWithoutAuthority, noAttributes);

            // then
            verifyNoInteractions(extendedAttributeService);
        }

        @Test
        void rejectsAttributes_whenRaProfileHasNoAuthority() {
            // given
            RaProfile raProfileWithoutAuthority = new RaProfile();
            List<RequestAttribute> revokeAttributes = List.of(createAttribute());

            // when
            ThrowingCallable validate = () -> raProfileAttributes
                    .validateRevokeAttributes(raProfileWithoutAuthority, revokeAttributes);

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("Revoke certificate attributes");
            verifyNoInteractions(extendedAttributeService);
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private static RaProfile createRaProfileOnConnector(UUID connectorUuid) {
        AuthorityInstanceReference authority = new AuthorityInstanceReference();
        authority.setConnectorUuid(connectorUuid);
        RaProfile raProfile = new RaProfile();
        raProfile.setAuthorityInstanceReference(authority);
        return raProfile;
    }

    private static RequestAttribute createAttribute() {
        return aDataAttributeValue().withUuid(UUID.randomUUID()).withName("attribute").build();
    }
}
