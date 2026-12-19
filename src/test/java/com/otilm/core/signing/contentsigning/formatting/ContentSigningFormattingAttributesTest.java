package com.otilm.core.signing.contentsigning.formatting;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.interfaces.client.v2.signing.SignatureFormattingSyncApiClient;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.properties.CustomAttributeProperties;
import com.otilm.api.model.common.attribute.common.properties.InfoAttributeProperties;
import com.otilm.api.model.common.attribute.common.properties.MetadataAttributeProperties;
import com.otilm.api.model.common.attribute.v3.CustomAttributeV3;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.GroupAttributeV3;
import com.otilm.api.model.common.attribute.v3.InfoAttributeV3;
import com.otilm.api.model.common.attribute.v3.MetadataAttributeV3;
import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.api.model.connector.signatures.formatting.v2.ReservedAttributeGroups;
import com.otilm.api.model.connector.signatures.formatting.v2.SignatureFormattingAttributesDto;
import com.otilm.api.model.connector.signatures.formatting.v2.SignatureFormattingOperation;
import com.otilm.core.client.ConnectorApiFactory;
import java.util.List;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.builders.DataAttributeV3Builder.aDataAttribute;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ContentSigningFormattingAttributesTest {

    private static final String FAMILY = "pades";

    @Mock
    ConnectorApiFactory connectorApiFactory;
    @Mock
    SignatureFormattingSyncApiClient apiClient;
    @Mock
    ApiClientConnectorInfo connector;

    ContentSigningFormattingAttributes attributes;

    @BeforeEach
    void createAggregator() {
        attributes = new ContentSigningFormattingAttributes(connectorApiFactory);
    }

    @Nested
    class ReachableOperations {

        @Test
        void reachesOnlyTheComputeAndEmbedPair_whenTheLevelIsSigned() {
            // given
            var requestedLevel = SignatureLevel.SIGNED;

            // when
            List<SignatureFormattingOperation> reached = ContentSigningFormattingAttributes
                    .reachableOperations(requestedLevel);

            // then
            assertThat(reached)
                    .containsExactly(SignatureFormattingOperation.COMPUTE_DTBS,
                            SignatureFormattingOperation.EMBED_SIGNATURE_VALUE);
        }

        @Test
        void addsTheSignatureTimestampTwins_whenTheLevelIsTimestamped() {
            // given
            var requestedLevel = SignatureLevel.TIMESTAMPED;

            // when
            List<SignatureFormattingOperation> reached = ContentSigningFormattingAttributes
                    .reachableOperations(requestedLevel);

            // then
            assertThat(reached)
                    .containsExactly(SignatureFormattingOperation.COMPUTE_DTBS,
                            SignatureFormattingOperation.EMBED_SIGNATURE_VALUE,
                            SignatureFormattingOperation.COMPUTE_SIGNATURE_TIMESTAMP_IMPRINT,
                            SignatureFormattingOperation.EMBED_SIGNATURE_TIMESTAMP);
        }

        @Test
        void reachesOnlyTheComputeAndEmbedPair_whenTheLevelIsNull() {
            // given — no level, so the smallest set is the safe default

            // when
            List<SignatureFormattingOperation> reached = ContentSigningFormattingAttributes.reachableOperations(null);

            // then
            assertThat(reached)
                    .containsExactly(SignatureFormattingOperation.COMPUTE_DTBS,
                            SignatureFormattingOperation.EMBED_SIGNATURE_VALUE);
        }
    }

    @Nested
    class Aggregate {

        @Test
        void aggregatesTheReachableSchemasIntoOneFlatSet_whenLevelIsSigned() throws Exception {
            // given
            when(connectorApiFactory.getSignatureFormattingApiClientV2(connector)).thenReturn(apiClient);
            when(apiClient.listFormattingAttributes(connector, SignatureFormattingOperation.COMPUTE_DTBS, FAMILY))
                    .thenReturn(createProfileListing(attribute("reason")));
            when(apiClient
                    .listFormattingAttributes(connector, SignatureFormattingOperation.EMBED_SIGNATURE_VALUE, FAMILY))
                    .thenReturn(createProfileListing(attribute("padding")));

            // when
            ContentSigningFormattingDefinitions aggregated = attributes
                    .aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThat(aggregated.signingProfileAttributes())
                    .extracting(BaseAttribute::getName)
                    .containsExactlyInAnyOrder("reason", "padding");
            verify(apiClient, never())
                    .listFormattingAttributes(connector, SignatureFormattingOperation.EMBED_SIGNATURE_TIMESTAMP,
                            FAMILY);
        }

        @Test
        void returnsSigningRequestAttributesApart_whenComputeDtbsListsThem() throws Exception {
            // given
            var signingRequestAttribute = attribute("reason");
            var signingProfileAttribute = attribute("padding");
            when(connectorApiFactory.getSignatureFormattingApiClientV2(connector)).thenReturn(apiClient);
            when(apiClient.listFormattingAttributes(connector, SignatureFormattingOperation.COMPUTE_DTBS, FAMILY))
                    .thenReturn(new SignatureFormattingAttributesDto(List.of(signingProfileAttribute),
                            List.of(signingRequestAttribute)));
            when(apiClient
                    .listFormattingAttributes(connector, SignatureFormattingOperation.EMBED_SIGNATURE_VALUE, FAMILY))
                    .thenReturn(createProfileListing());

            // when
            ContentSigningFormattingDefinitions aggregated = attributes
                    .aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThat(aggregated.signingRequestAttributes()).containsExactly(signingRequestAttribute);
            assertThat(aggregated.signingProfileAttributes()).containsExactly(signingProfileAttribute);
        }

        @Test
        void fetchesTheTimestampTwinsToo_whenLevelIsTimestamped() throws Exception {
            // given
            when(connectorApiFactory.getSignatureFormattingApiClientV2(connector)).thenReturn(apiClient);
            when(apiClient.listFormattingAttributes(any(), any(), any())).thenReturn(createProfileListing());

            // when
            attributes.aggregate(connector, FAMILY, SignatureLevel.TIMESTAMPED);

            // then
            verify(apiClient)
                    .listFormattingAttributes(connector,
                            SignatureFormattingOperation.COMPUTE_SIGNATURE_TIMESTAMP_IMPRINT, FAMILY);
            verify(apiClient)
                    .listFormattingAttributes(connector, SignatureFormattingOperation.EMBED_SIGNATURE_TIMESTAMP,
                            FAMILY);
        }

        @Test
        void keepsOneCopyOfAName_whenTwoOperationsDeclareItIdentically() throws Exception {
            // given: the very same declaration object is handed back for every operation
            when(connectorApiFactory.getSignatureFormattingApiClientV2(connector)).thenReturn(apiClient);
            when(apiClient.listFormattingAttributes(any(), any(), any()))
                    .thenReturn(createProfileListing(attribute("reason")));

            // when
            ContentSigningFormattingDefinitions aggregated = attributes
                    .aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThat(aggregated.signingProfileAttributes()).hasSize(1);
        }

        @Test
        void treatsTwoDeclarationsAsConsistent_whenTheyAreBuiltApartButFieldIdentical() throws Exception {
            // given: two operations each return their OWN freshly built instance -- as a real connector would after
            // deserializing two separate HTTP responses -- but the fields describe the identical attribute
            when(connectorApiFactory.getSignatureFormattingApiClientV2(connector)).thenReturn(apiClient);
            when(apiClient.listFormattingAttributes(connector, SignatureFormattingOperation.COMPUTE_DTBS, FAMILY))
                    .thenReturn(createProfileListing(attribute("reason")));
            when(apiClient
                    .listFormattingAttributes(connector, SignatureFormattingOperation.EMBED_SIGNATURE_VALUE, FAMILY))
                    .thenReturn(createProfileListing(attribute("reason")));

            // when
            ContentSigningFormattingDefinitions aggregated = attributes
                    .aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then: no rejection, and only one copy survives the merge
            assertThat(aggregated.signingProfileAttributes())
                    .extracting(BaseAttribute::getName)
                    .containsExactly("reason");
        }

        @Test
        void rejectsTheConnector_whenTwoOperationsDeclareTheSameNameWithDifferentContentTypes() throws Exception {
            // given: same name, different content type -- a shared name must mean one shared value
            when(connectorApiFactory.getSignatureFormattingApiClientV2(connector)).thenReturn(apiClient);
            when(apiClient.listFormattingAttributes(connector, SignatureFormattingOperation.COMPUTE_DTBS, FAMILY))
                    .thenReturn(createProfileListing(attribute("reason")));
            DataAttributeV3 divergent = attribute("reason");
            divergent.setContentType(AttributeContentType.INTEGER);
            when(apiClient
                    .listFormattingAttributes(connector, SignatureFormattingOperation.EMBED_SIGNATURE_VALUE, FAMILY))
                    .thenReturn(createProfileListing(divergent));

            // when
            ThrowingCallable aggregate = () -> attributes.aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThatThrownBy(aggregate).isInstanceOf(ValidationException.class).hasMessageContaining("reason");
        }

        @Test
        void rejectsTheConnector_whenTwoOperationsDeclareTheSameNameWithDifferentProperties() throws Exception {
            // given: same name and content type, but one operation marks it required and the other does not
            when(connectorApiFactory.getSignatureFormattingApiClientV2(connector)).thenReturn(apiClient);
            when(apiClient.listFormattingAttributes(connector, SignatureFormattingOperation.COMPUTE_DTBS, FAMILY))
                    .thenReturn(createProfileListing(attribute("reason")));
            DataAttributeV3 divergent = attribute("reason");
            divergent.getProperties().setRequired(true);
            when(apiClient
                    .listFormattingAttributes(connector, SignatureFormattingOperation.EMBED_SIGNATURE_VALUE, FAMILY))
                    .thenReturn(createProfileListing(divergent));

            // when
            ThrowingCallable aggregate = () -> attributes.aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThatThrownBy(aggregate).isInstanceOf(ValidationException.class).hasMessageContaining("reason");
        }

        @Test
        void namesBothOperations_whenTwoOperationsDeclareTheSameNameDifferently() throws Exception {
            // given
            when(connectorApiFactory.getSignatureFormattingApiClientV2(connector)).thenReturn(apiClient);
            when(apiClient.listFormattingAttributes(connector, SignatureFormattingOperation.COMPUTE_DTBS, FAMILY))
                    .thenReturn(createProfileListing(attribute("reason")));
            DataAttributeV3 divergent = attribute("reason");
            divergent.setContentType(AttributeContentType.INTEGER);
            when(apiClient
                    .listFormattingAttributes(connector, SignatureFormattingOperation.EMBED_SIGNATURE_VALUE, FAMILY))
                    .thenReturn(createProfileListing(divergent));

            // when
            ThrowingCallable aggregate = () -> attributes.aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThatThrownBy(aggregate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("'%s'".formatted(SignatureFormattingOperation.COMPUTE_DTBS.getCode()))
                    .hasMessageContaining(
                            "'%s'".formatted(SignatureFormattingOperation.EMBED_SIGNATURE_VALUE.getCode()));
        }

        @Test
        void treatsAnOperationAsListingNothing_whenItsAttributeListsAreNull() throws Exception {
            // given: one operation declares nothing at all, signalled by a null list rather than an empty one
            when(connectorApiFactory.getSignatureFormattingApiClientV2(connector)).thenReturn(apiClient);
            when(apiClient.listFormattingAttributes(connector, SignatureFormattingOperation.COMPUTE_DTBS, FAMILY))
                    .thenReturn(new SignatureFormattingAttributesDto(null, null));
            when(apiClient
                    .listFormattingAttributes(connector, SignatureFormattingOperation.EMBED_SIGNATURE_VALUE, FAMILY))
                    .thenReturn(createProfileListing(attribute("padding")));

            // when
            ContentSigningFormattingDefinitions aggregated = attributes
                    .aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThat(aggregated.signingProfileAttributes())
                    .extracting(BaseAttribute::getName)
                    .containsExactly("padding");
        }

        @Test
        void returnsNoAttributes_whenEveryListingIsEmpty() throws Exception {
            // given
            when(connectorApiFactory.getSignatureFormattingApiClientV2(connector)).thenReturn(apiClient);
            when(apiClient.listFormattingAttributes(any(), any(), any())).thenReturn(createProfileListing());

            // when
            ContentSigningFormattingDefinitions aggregated = attributes
                    .aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThat(aggregated.all()).isEmpty();
        }
    }

    @Nested
    class SigningRequestAttributeRules {

        @Test
        void rejectsTheListing_whenAnOperationOtherThanComputeDtbsListsSigningRequestAttributes() throws Exception {
            // given
            var listedOnEmbed = createRequestListing(attribute("reason"));
            stubListings(createProfileListing(), listedOnEmbed);

            // when
            ThrowingCallable aggregate = () -> attributes.aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThatThrownBy(aggregate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(SignatureFormattingOperation.EMBED_SIGNATURE_VALUE.getCode())
                    .hasMessageContaining("only computeDtbs lists signing request attributes");
        }

        @Test
        void rejectsTheListing_whenASigningRequestAttributeIsNotADataAttribute() throws Exception {
            // given
            var infoAttribute = new InfoAttributeV3();
            infoAttribute.setName("notice");
            stubListings(createRequestListing(infoAttribute), createProfileListing());

            // when
            ThrowingCallable aggregate = () -> attributes.aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThatThrownBy(aggregate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(infoAttribute.getName())
                    .hasMessageContaining("a signing request attribute must be a data attribute");
        }

        @Test
        void rejectsTheListing_whenANameIsBothASigningProfileAndASigningRequestAttribute() throws Exception {
            // given
            var sharedName = "reason";
            stubListings(createRequestListing(attribute(sharedName)), createProfileListing(attribute(sharedName)));

            // when
            ThrowingCallable aggregate = () -> attributes.aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThatThrownBy(aggregate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("'%s'".formatted(sharedName))
                    .hasMessageContaining("a name belongs to one list only");
        }

        @Test
        void rejectsTheListing_whenAGroupSharesASigningRequestAttributesName() throws Exception {
            // given
            var sharedName = "reason";
            var grouped = attribute("location");
            grouped.getProperties().setGroup(sharedName);
            stubListings(createRequestListing(attribute(sharedName), grouped), createProfileListing());

            // when
            ThrowingCallable aggregate = () -> attributes.aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThatThrownBy(aggregate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("'%s'".formatted(sharedName))
                    .hasMessageContaining("a group and a signing request attribute need distinct names");
        }

        @Test
        void rejectsTheListing_whenAGroupSharesAGroupedSigningRequestAttributesName() throws Exception {
            // given
            var sharedName = "reason";
            var groupedUnderAnother = attribute(sharedName);
            groupedUnderAnother.getProperties().setGroup("visibleSignature");
            var groupedUnderTheSharedName = attribute("location");
            groupedUnderTheSharedName.getProperties().setGroup(sharedName);
            stubListings(createRequestListing(groupedUnderAnother, groupedUnderTheSharedName), createProfileListing());

            // when
            ThrowingCallable aggregate = () -> attributes.aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThatThrownBy(aggregate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("'%s'".formatted(sharedName))
                    .hasMessageContaining("a group and a signing request attribute need distinct names");
        }

        @Test
        void rejectsTheListing_whenASigningRequestAttributesGroupIsBlank() throws Exception {
            // given
            var underABlankGroup = attribute("location");
            underABlankGroup.getProperties().setGroup(" ");
            stubListings(createRequestListing(underABlankGroup), createProfileListing());

            // when
            ThrowingCallable aggregate = () -> attributes.aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThatThrownBy(aggregate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("'%s'".formatted(underABlankGroup.getName()))
                    .hasMessageContaining("blank");
        }

        @Test
        void rejectsTheListing_whenASigningRequestAttributeTakesAReservedGroup() throws Exception {
            // given
            var reservedGroup = ReservedAttributeGroups.PREFIX + "signer";
            var underAReservedGroup = attribute("location");
            underAReservedGroup.getProperties().setGroup(reservedGroup);
            stubListings(createRequestListing(underAReservedGroup), createProfileListing());

            // when
            ThrowingCallable aggregate = () -> attributes.aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThatThrownBy(aggregate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("'%s'".formatted(reservedGroup))
                    .hasMessageContaining("reserved for the platform");
        }

        @Test
        void rejectsTheListing_whenASigningProfileAttributeTakesAReservedGroup() throws Exception {
            // given
            var reservedGroup = ReservedAttributeGroups.PREFIX + "signer";
            var underAReservedGroup = attribute("reason");
            underAReservedGroup.getProperties().setGroup(reservedGroup);
            stubListings(createRequestListing(), createProfileListing(underAReservedGroup));

            // when
            ThrowingCallable aggregate = () -> attributes.aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThatThrownBy(aggregate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("'%s'".formatted(reservedGroup))
                    .hasMessageContaining("reserved for the platform");
        }

        @Test
        void rejectsTheListing_whenAnInfoAttributeTakesAReservedGroup() throws Exception {
            // given
            var reservedGroup = ReservedAttributeGroups.PREFIX + "platform";
            var notice = createInfoAttributeInGroup("notice", reservedGroup);
            stubListings(createRequestListing(), createProfileListing(notice));

            // when
            ThrowingCallable aggregate = () -> attributes.aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThatThrownBy(aggregate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("'%s'".formatted(reservedGroup))
                    .hasMessageContaining("reserved for the platform");
        }

        @Test
        void rejectsTheListing_whenAGroupAttributeHoldsAnAttributeInAReservedGroup() throws Exception {
            // given
            var reservedGroup = ReservedAttributeGroups.PREFIX + "platform";
            var nestedNotice = createInfoAttributeInGroup("notice", reservedGroup);
            var wrapper = new GroupAttributeV3();
            wrapper.setName("signerDetails");
            wrapper.setContent(List.of(nestedNotice));
            stubListings(createRequestListing(), createProfileListing(wrapper));

            // when
            ThrowingCallable aggregate = () -> attributes.aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThatThrownBy(aggregate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("'%s' in group '%s'".formatted(nestedNotice.getName(), reservedGroup));
        }

        @ParameterizedTest
        @MethodSource("metadataAndCustomAttributesInAGroup")
        void rejectsTheListing_whenAMetadataOrCustomAttributeTakesAReservedGroup(
                Function<String, BaseAttribute> inGroup) throws Exception {
            // given
            var reservedGroup = ReservedAttributeGroups.PREFIX + "platform";
            var underAReservedGroup = inGroup.apply(reservedGroup);
            stubListings(createRequestListing(), createProfileListing(underAReservedGroup));

            // when
            ThrowingCallable aggregate = () -> attributes.aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThatThrownBy(aggregate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("'%s' in group '%s'".formatted(underAReservedGroup.getName(), reservedGroup))
                    .hasMessageContaining("reserved for the platform");
        }

        @ParameterizedTest
        @MethodSource("metadataAndCustomAttributesInAGroup")
        void acceptsTheListing_whenAMetadataOrCustomAttributeTakesAnOrdinaryGroup(
                Function<String, BaseAttribute> inGroup) throws Exception {
            // given
            var ordinaryGroup = "signer";
            var underAnOrdinaryGroup = inGroup.apply(ordinaryGroup);
            stubListings(createRequestListing(), createProfileListing(underAnOrdinaryGroup));

            // when
            ContentSigningFormattingDefinitions aggregated = attributes
                    .aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThat(aggregated.signingProfileAttributes()).containsExactly(underAnOrdinaryGroup);
        }

        @Test
        void rejectsTheListing_whenItDeclaresASigningRequestAttributeTwiceDifferently() throws Exception {
            // given
            var location = attribute("location");
            var divergentLocation = attribute("location");
            divergentLocation.setContentType(AttributeContentType.INTEGER);
            stubListings(createRequestListing(location, divergentLocation), createProfileListing());

            // when
            ThrowingCallable aggregate = () -> attributes.aggregate(connector, FAMILY, SignatureLevel.SIGNED);

            // then
            assertThatThrownBy(aggregate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("'%s' twice".formatted(location.getName()))
                    .hasMessageNotContaining("earlier operation");
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static Stream<Arguments> metadataAndCustomAttributesInAGroup() {
            Function<String, BaseAttribute> metadataInGroup = group -> createMetadataAttributeInGroup("signedBy",
                    group);
            Function<String, BaseAttribute> customInGroup = group -> createCustomAttributeInGroup("department", group);
            return Stream
                    .of(Arguments.of(named("metadata attribute", metadataInGroup)),
                            Arguments.of(named("custom attribute", customInGroup)));
        }

        private void stubListings(SignatureFormattingAttributesDto computeDtbs,
                SignatureFormattingAttributesDto embedSignatureValue) throws ConnectorException {
            when(connectorApiFactory.getSignatureFormattingApiClientV2(connector)).thenReturn(apiClient);
            when(apiClient.listFormattingAttributes(connector, SignatureFormattingOperation.COMPUTE_DTBS, FAMILY))
                    .thenReturn(computeDtbs);
            when(apiClient
                    .listFormattingAttributes(connector, SignatureFormattingOperation.EMBED_SIGNATURE_VALUE, FAMILY))
                    .thenReturn(embedSignatureValue);
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static SignatureFormattingAttributesDto createRequestListing(BaseAttribute... signingRequestAttributes) {
        return new SignatureFormattingAttributesDto(List.of(), List.of(signingRequestAttributes));
    }

    private static SignatureFormattingAttributesDto createProfileListing(BaseAttribute... signingProfileAttributes) {
        return new SignatureFormattingAttributesDto(List.of(signingProfileAttributes), List.of());
    }

    private static InfoAttributeV3 createInfoAttributeInGroup(String name, String group) {
        var properties = new InfoAttributeProperties();
        properties.setGroup(group);
        var info = new InfoAttributeV3();
        info.setName(name);
        info.setProperties(properties);
        return info;
    }

    private static MetadataAttributeV3 createMetadataAttributeInGroup(String name, String group) {
        var properties = new MetadataAttributeProperties();
        properties.setGroup(group);
        var metadata = new MetadataAttributeV3();
        metadata.setName(name);
        metadata.setProperties(properties);
        return metadata;
    }

    private static CustomAttributeV3 createCustomAttributeInGroup(String name, String group) {
        var properties = new CustomAttributeProperties();
        properties.setGroup(group);
        var custom = new CustomAttributeV3();
        custom.setName(name);
        custom.setProperties(properties);
        return custom;
    }

    private static DataAttributeV3 attribute(String name) {
        return aDataAttribute().withUuid(UUID.nameUUIDFromBytes(name.getBytes())).withName(name).build();
    }
}
