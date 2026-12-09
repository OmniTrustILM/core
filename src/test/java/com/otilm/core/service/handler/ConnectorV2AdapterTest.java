package com.otilm.core.service.handler;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.exception.ConnectorCommunicationException;
import com.otilm.api.exception.ConnectorEntityNotFoundException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ConnectorServerException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.interfaces.client.v2.InfoSyncApiClient;
import com.otilm.api.interfaces.client.v2.signing.SignatureFormattingSyncApiClient;
import com.otilm.api.model.client.connector.v2.ConnectorInterface;
import com.otilm.api.model.client.connector.v2.ConnectorInterfaceInfo;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.client.connector.v2.InfoResponse;
import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFormattingDeclarationDto;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureLevelDeclarationDto;
import com.otilm.api.model.core.connector.v2.ConnectInfoV2;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.repository.ConnectorContentSigningDeclarationRepository;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.service.writer.KeyTransferCapabilityWriter;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.http.HttpStatus;

import static com.otilm.core.util.builders.ConnectorBuilder.aConnector;
import static com.otilm.core.util.builders.SignatureFamilyDeclarationDtoBuilder.aFamilyDeclaration;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class ConnectorV2AdapterTest {

    private final ConnectorV2Adapter adapter = new ConnectorV2Adapter();

    @Test
    void missingMandatoryInterface_throws() {
        ConnectInfoV2 connectInfo = connectInfo(ConnectorInterface.INFO, ConnectorInterface.HEALTH);
        assertThatThrownBy(() -> adapter.validateConnection(connectInfo))
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("missing mandatory interfaces");
    }

    @Test
    void onlyMandatoryCommons_throwsMissingFunctional() {
        ConnectInfoV2 connectInfo = connectInfo(ConnectorInterface.INFO, ConnectorInterface.HEALTH,
                ConnectorInterface.METRICS);
        assertThatThrownBy(() -> adapter.validateConnection(connectInfo))
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("functional");
    }

    /** ATTRIBUTES is a common interface, so it must not count toward the functional-interface requirement. */
    @Test
    void commonsWithAttributes_throwsMissingFunctional() {
        ConnectInfoV2 connectInfo = connectInfo(ConnectorInterface.INFO, ConnectorInterface.HEALTH,
                ConnectorInterface.METRICS, ConnectorInterface.ATTRIBUTES);
        assertThatThrownBy(() -> adapter.validateConnection(connectInfo))
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("functional");
    }

    /** A malformed connector entry with a null interface code must be rejected as a validation error, not NPE. */
    @Test
    void malformedInterfaceWithNullCode_throws() {
        ConnectInfoV2 connectInfo = new ConnectInfoV2();
        connectInfo
                .setInterfaces(List
                        .of(iface(ConnectorInterface.INFO), iface(ConnectorInterface.HEALTH),
                                iface(ConnectorInterface.METRICS), iface(ConnectorInterface.AUTHORITY),
                                new ConnectorInterfaceInfo(null, "2.0", List.of())));
        assertThatThrownBy(() -> adapter.validateConnection(connectInfo))
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("no code");
    }

    @Test
    void acceptsAnswer_whenItHasMandatoryAndFunctionalInterfaces() {
        // given
        ConnectInfoV2 connectInfo = connectInfo(ConnectorInterface.INFO, ConnectorInterface.HEALTH,
                ConnectorInterface.METRICS, ConnectorInterface.AUTHORITY);

        // when
        ThrowingCallable validate = () -> adapter.validateConnection(connectInfo);

        // then
        assertThatCode(validate).doesNotThrowAnyException();
    }

    @Test
    void acceptsAnswer_whenItAlsoHasAttributes() {
        // given
        ConnectInfoV2 connectInfo = connectInfo(ConnectorInterface.INFO, ConnectorInterface.HEALTH,
                ConnectorInterface.METRICS, ConnectorInterface.ATTRIBUTES, ConnectorInterface.AUTHORITY);

        // when
        ThrowingCallable validate = () -> adapter.validateConnection(connectInfo);

        // then
        assertThatCode(validate).doesNotThrowAnyException();
    }

    @Test
    void refusesAnswer_whenAContentSigningConnectorSendsNoDeclaration() {
        // given
        ConnectInfoV2 connectInfo = contentSigningConnectInfo();
        connectInfo.setSignatureFormattingDeclaration(null);

        // when
        ThrowingCallable validate = () -> adapter.validateConnection(connectInfo);

        // then
        assertThatThrownBy(validate).isInstanceOf(ValidationException.class).hasMessageContaining("declaration");
    }

    @ParameterizedTest
    @MethodSource("workflowsOnTheWrongVersion")
    void refusesAnswer_whenASigningWorkflowIsAdvertisedOnTheWrongVersion(ConnectorInterfaceInfo misadvertised) {
        // given
        ConnectInfoV2 connectInfo = connectInfo(ConnectorInterface.INFO, ConnectorInterface.HEALTH,
                ConnectorInterface.METRICS);
        connectInfo
                .setInterfaces(Stream.concat(connectInfo.getInterfaces().stream(), Stream.of(misadvertised)).toList());

        // when
        ThrowingCallable validate = () -> adapter.validateConnection(connectInfo);

        // then
        assertThatThrownBy(validate)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("'%s' feature on signatureFormatting %s"
                        .formatted(misadvertised.getFeatures().getFirst().getCode(), misadvertised.getVersion()));
    }

    @Test
    void acceptsAnswer_whenTimestampingIsAdvertisedOnV1() {
        // given
        ConnectInfoV2 connectInfo = connectInfo(ConnectorInterface.INFO, ConnectorInterface.HEALTH,
                ConnectorInterface.METRICS);
        var timestampingOnV1 = new ConnectorInterfaceInfo(ConnectorInterface.SIGNATURE_FORMATTING, "v1",
                List.of(FeatureFlag.STATELESS, FeatureFlag.TIMESTAMPING));
        connectInfo
                .setInterfaces(
                        Stream.concat(connectInfo.getInterfaces().stream(), Stream.of(timestampingOnV1)).toList());

        // when
        ThrowingCallable validate = () -> adapter.validateConnection(connectInfo);

        // then
        assertThatCode(validate).doesNotThrowAnyException();
    }

    // ── CheckConnection ──────────────────────────────────────────────────────

    @Nested
    class CheckConnection {

        @Test
        void fetchesTheDeclaration_whenTheConnectorServesContentSigning() throws Exception {
            // given
            SignatureFormattingDeclarationDto declared = aFamilyDeclaration().buildDeclaration();
            ApiClientConnectorInfo connectorInfo = mock(ApiClientConnectorInfo.class);
            ConnectorApiFactory apiFactory = apiFactoryAnswering(connectorInfo,
                    infoResponse(createContentSigningInterface()), declared);
            adapter.setConnectorApiFactory(apiFactory);

            // when
            ConnectInfoV2 connectInfo = adapter.checkConnection(connectorInfo);

            // then
            assertThat(connectInfo.getSignatureFormattingDeclaration()).usingRecursiveComparison().isEqualTo(declared);
        }

        @Test
        void composesTheLevelName_whenTheConnectorLeftItUnnamed() throws Exception {
            // given
            SignatureFormattingDeclarationDto declared = aFamilyDeclaration()
                    .withHighestLevel(SignatureLevel.SIGNED)
                    .withLevelName(SignatureLevel.SIGNED, null)
                    .buildDeclaration();
            ApiClientConnectorInfo connectorInfo = mock(ApiClientConnectorInfo.class);
            adapter
                    .setConnectorApiFactory(apiFactoryAnswering(connectorInfo,
                            infoResponse(createContentSigningInterface()), declared));

            // when
            ConnectInfoV2 connectInfo = adapter.checkConnection(connectorInfo);

            // then
            assertThat(connectInfo.getSignatureFormattingDeclaration().getFamilies().getFirst().getLevels())
                    .extracting(SignatureLevelDeclarationDto::getName)
                    .containsExactly("PAdES");
        }

        @ParameterizedTest
        @MethodSource("declarationRouteFaults")
        void reportsAConnectorFault_whenTheDeclarationRouteFails(ConnectorException fault) throws Exception {
            // given
            ApiClientConnectorInfo connectorInfo = mock(ApiClientConnectorInfo.class);
            ConnectorApiFactory apiFactory = apiFactoryAnswering(connectorInfo,
                    infoResponse(createContentSigningInterface()), null);
            when(apiFactory.getSignatureFormattingApiClientV2(connectorInfo).getFormattingDeclaration(connectorInfo))
                    .thenThrow(fault);
            adapter.setConnectorApiFactory(apiFactory);

            // when
            ThrowingCallable connect = () -> adapter.checkConnection(connectorInfo);

            // then
            assertThatThrownBy(connect)
                    .isExactlyInstanceOf(ConnectorException.class)
                    .hasMessageContaining("content-signing declaration")
                    .hasCause(fault);
        }

        @Test
        void passesTheFailureThrough_whenTheConnectorIsUnreachable() throws Exception {
            // given
            ApiClientConnectorInfo connectorInfo = mock(ApiClientConnectorInfo.class);
            ConnectorApiFactory apiFactory = apiFactoryAnswering(connectorInfo,
                    infoResponse(createContentSigningInterface()), null);
            var unreachable = new ConnectorCommunicationException("connection refused", connectorInfo);
            when(apiFactory.getSignatureFormattingApiClientV2(connectorInfo).getFormattingDeclaration(connectorInfo))
                    .thenThrow(unreachable);
            adapter.setConnectorApiFactory(apiFactory);

            // when
            ThrowingCallable connect = () -> adapter.checkConnection(connectorInfo);

            // then
            assertThatThrownBy(connect).isSameAs(unreachable);
        }

        @Test
        void asksForNoDeclaration_whenTheConnectorServesNoContentSigning() throws Exception {
            // given
            ApiClientConnectorInfo connectorInfo = mock(ApiClientConnectorInfo.class);
            ConnectorApiFactory apiFactory = apiFactoryAnswering(connectorInfo,
                    infoResponse(iface(ConnectorInterface.AUTHORITY)), null);
            adapter.setConnectorApiFactory(apiFactory);

            // when
            ConnectInfoV2 connectInfo = adapter.checkConnection(connectorInfo);

            // then
            assertThat(connectInfo.getSignatureFormattingDeclaration()).isNull();
            verify(apiFactory, never()).getSignatureFormattingApiClientV2(connectorInfo);
        }

        // ── Helpers ──────────────────────────────────────────────────────────

        private static InfoResponse infoResponse(ConnectorInterfaceInfo functionalInterface) {
            InfoResponse infoResponse = new InfoResponse();
            infoResponse
                    .setInterfaces(List
                            .of(iface(ConnectorInterface.INFO), iface(ConnectorInterface.HEALTH),
                                    iface(ConnectorInterface.METRICS), functionalInterface));
            return infoResponse;
        }

        private static Stream<ConnectorException> declarationRouteFaults() {
            return Stream
                    .of(new ConnectorEntityNotFoundException("declaration not found"),
                            new ConnectorServerException("declaration failed", HttpStatus.INTERNAL_SERVER_ERROR));
        }

        private static ConnectorApiFactory apiFactoryAnswering(ApiClientConnectorInfo connectorInfo,
                InfoResponse infoResponse, SignatureFormattingDeclarationDto declaration) throws Exception {
            ConnectorApiFactory apiFactory = mock(ConnectorApiFactory.class);
            InfoSyncApiClient infoClient = mock(InfoSyncApiClient.class);
            when(apiFactory.getInfoApiClientV2(connectorInfo)).thenReturn(infoClient);
            when(infoClient.getConnectorInfo(connectorInfo)).thenReturn(infoResponse);
            SignatureFormattingSyncApiClient formattingClient = mock(SignatureFormattingSyncApiClient.class);
            when(apiFactory.getSignatureFormattingApiClientV2(connectorInfo)).thenReturn(formattingClient);
            when(formattingClient.getFormattingDeclaration(connectorInfo)).thenReturn(declaration);
            return apiFactory;
        }
    }

    // ── UpdateConnectorFunctions ─────────────────────────────────────────────

    @Nested
    class UpdateConnectorFunctions {

        @Test
        void forgetsWhatTheConnectorsProfilesExport() throws Exception {
            // given
            KeyTransferCapabilityWriter capabilities = mock(KeyTransferCapabilityWriter.class);
            adapter.setKeyTransferCapabilityWriter(capabilities);
            adapter.setConnectorInterfaceRepository(mock(ConnectorInterfaceRepository.class));
            adapter.setContentSigningDeclarationRepository(mock(ConnectorContentSigningDeclarationRepository.class));
            Connector connector = aConnector().build();
            ConnectInfoV2 connectInfo = connectInfo(ConnectorInterface.INFO, ConnectorInterface.HEALTH,
                    ConnectorInterface.METRICS, ConnectorInterface.CRYPTOGRAPHY);

            // when
            adapter.updateConnectorFunctions(connector, connectInfo);

            // then
            verify(capabilities).forgetForConnector(connector.getUuid());
        }

        @Test
        void storesTheDeclaration_whenTheConnectorSendsOne() throws Exception {
            // given
            ConnectorContentSigningDeclarationRepository declarations = wireDeclarations();
            Connector connector = aConnector().build();
            ConnectInfoV2 connectInfo = contentSigningConnectInfo();

            // when
            adapter.updateConnectorFunctions(connector, connectInfo);

            // then
            verify(declarations)
                    .save(argThat(stored -> stored.getConnectorUuid().equals(connector.getUuid())
                            && stored.getDeclaration() == connectInfo.getSignatureFormattingDeclaration()));
        }

        @Test
        void forgetsTheDeclaration_whenTheConnectorServesNoContentSigning() throws Exception {
            // given
            ConnectorContentSigningDeclarationRepository declarations = wireDeclarations();
            Connector connector = aConnector().build();
            ConnectInfoV2 connectInfo = connectInfo(ConnectorInterface.INFO, ConnectorInterface.HEALTH,
                    ConnectorInterface.METRICS, ConnectorInterface.AUTHORITY);
            connectInfo.setSignatureFormattingDeclaration(aFamilyDeclaration().buildDeclaration());

            // when
            adapter.updateConnectorFunctions(connector, connectInfo);

            // then
            verify(declarations).deleteById(connector.getUuid());
        }

        @Test
        void failsItsInvariant_whenAnUnvalidatedFormattingAnswerLacksTheDeclaration() {
            // given
            ConnectorContentSigningDeclarationRepository declarations = wireDeclarations();
            Connector connector = aConnector().build();
            ConnectInfoV2 withoutDeclaration = contentSigningConnectInfo();
            withoutDeclaration.setSignatureFormattingDeclaration(null);

            // when
            ThrowingCallable update = () -> adapter.updateConnectorFunctions(connector, withoutDeclaration);

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(NullPointerException.class)
                    .hasMessageContaining("validateConnection refuses");
            verifyNoInteractions(declarations);
        }

        // ── Helpers ──────────────────────────────────────────────────────────

        private ConnectorContentSigningDeclarationRepository wireDeclarations() {
            ConnectorContentSigningDeclarationRepository declarations = mock(
                    ConnectorContentSigningDeclarationRepository.class);
            adapter.setContentSigningDeclarationRepository(declarations);
            adapter.setKeyTransferCapabilityWriter(mock(KeyTransferCapabilityWriter.class));
            adapter.setConnectorInterfaceRepository(mock(ConnectorInterfaceRepository.class));
            return declarations;
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private static Stream<Named<ConnectorInterfaceInfo>> workflowsOnTheWrongVersion() {
        return Stream
                .of(named("content signing on v1",
                        new ConnectorInterfaceInfo(ConnectorInterface.SIGNATURE_FORMATTING, "v1",
                                List.of(FeatureFlag.CONTENT_SIGNING))),
                        named("timestamping on v2", new ConnectorInterfaceInfo(ConnectorInterface.SIGNATURE_FORMATTING,
                                "v2", List.of(FeatureFlag.TIMESTAMPING))));
    }

    private static ConnectInfoV2 connectInfo(ConnectorInterface... codes) {
        ConnectInfoV2 connectInfo = new ConnectInfoV2();
        connectInfo.setInterfaces(Arrays.stream(codes).map(ConnectorV2AdapterTest::iface).toList());
        return connectInfo;
    }

    private static ConnectorInterfaceInfo iface(ConnectorInterface code) {
        return new ConnectorInterfaceInfo(code, "2.0", List.of());
    }

    private static ConnectorInterfaceInfo createContentSigningInterface() {
        return new ConnectorInterfaceInfo(ConnectorInterface.SIGNATURE_FORMATTING, "v2",
                List.of(FeatureFlag.CONTENT_SIGNING));
    }

    private static ConnectInfoV2 contentSigningConnectInfo() {
        ConnectInfoV2 connectInfo = connectInfo(ConnectorInterface.INFO, ConnectorInterface.HEALTH,
                ConnectorInterface.METRICS);
        connectInfo
                .setInterfaces(Stream
                        .concat(connectInfo.getInterfaces().stream(), Stream.of(createContentSigningInterface()))
                        .toList());
        connectInfo.setSignatureFormattingDeclaration(aFamilyDeclaration().buildDeclaration());
        return connectInfo;
    }
}
