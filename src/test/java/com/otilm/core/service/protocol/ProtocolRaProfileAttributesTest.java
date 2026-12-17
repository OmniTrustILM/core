package com.otilm.core.service.protocol;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.service.v2.ExtendedAttributeService;
import java.util.List;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.builders.RequestAttributeV3Builder.aDataAttributeValue;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

@ExtendWith(MockitoExtension.class)
class ProtocolRaProfileAttributesTest {

    @Mock
    private ExtendedAttributeService extendedAttributeService;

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
