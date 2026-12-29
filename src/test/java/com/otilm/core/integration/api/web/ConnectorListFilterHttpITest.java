package com.otilm.core.integration.api.web;

import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.connector.FunctionGroupCode;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.Connector2FunctionGroup;
import com.otilm.core.dao.entity.FunctionGroup;
import com.otilm.core.dao.repository.Connector2FunctionGroupRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.FunctionGroupRepository;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.MetaDefinitions;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import static com.otilm.core.util.builders.ConnectorBuilder.aConnector;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.empty;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class ConnectorListFilterHttpITest extends BaseSpringBootTest {

    private static final String LIST_URL = "/v1/connectors";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ConnectorRepository connectorRepository;

    @Autowired
    private FunctionGroupRepository functionGroupRepository;

    @Autowired
    private Connector2FunctionGroupRepository connector2FunctionGroupRepository;

    @Test
    void returnsConnectorsOfKind_whenFilteredByKind() throws Exception {
        // given
        var requestedKind = "SoftKeyStore";
        saveConnector("soft-connected", ConnectorStatus.CONNECTED,
                providedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, requestedKind));
        saveConnector("soft-offline", ConnectorStatus.OFFLINE,
                providedKind(FunctionGroupCode.DISCOVERY_PROVIDER, requestedKind));
        saveConnector("other-kind", ConnectorStatus.CONNECTED,
                providedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, "ApiKey"));

        // when
        ResultActions response = mockMvc.perform(get(LIST_URL).param("kind", requestedKind));

        // then
        response
                .andExpectAll(status().isOk(),
                        jsonPath("$[*].name", containsInAnyOrder("soft-connected", "soft-offline")));
    }

    @Test
    void returnsConnectorsMatchingBoth_whenFilteredByKindAndFunctionGroup() throws Exception {
        // given
        var requestedKind = "SoftKeyStore";
        var requestedGroup = FunctionGroupCode.CREDENTIAL_PROVIDER;
        saveConnector("matching", ConnectorStatus.CONNECTED, providedKind(requestedGroup, requestedKind));
        saveConnector("other-group", ConnectorStatus.CONNECTED,
                providedKind(FunctionGroupCode.DISCOVERY_PROVIDER, requestedKind));
        saveConnector("other-kind", ConnectorStatus.CONNECTED, providedKind(requestedGroup, "ApiKey"));
        saveConnector("kind-in-other-group", ConnectorStatus.CONNECTED, providedKind(requestedGroup, "ApiKey"),
                providedKind(FunctionGroupCode.DISCOVERY_PROVIDER, requestedKind));

        // when
        ResultActions response = mockMvc
                .perform(get(LIST_URL).param("kind", requestedKind).param("functionGroup", requestedGroup.getCode()));

        // then
        response.andExpectAll(status().isOk(), jsonPath("$[*].name", contains("matching")));
    }

    @Test
    void returnsConnectorsMatchingBoth_whenFilteredByKindAndStatus() throws Exception {
        // given
        var requestedKind = "SoftKeyStore";
        var requestedStatus = ConnectorStatus.CONNECTED;
        saveConnector("matching", requestedStatus, providedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, requestedKind));
        saveConnector("other-status", ConnectorStatus.OFFLINE,
                providedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, requestedKind));
        saveConnector("other-kind", requestedStatus, providedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, "ApiKey"));

        // when
        ResultActions response = mockMvc
                .perform(get(LIST_URL).param("kind", requestedKind).param("status", requestedStatus.getCode()));

        // then
        response.andExpectAll(status().isOk(), jsonPath("$[*].name", contains("matching")));
    }

    @Test
    void returnsConnectorsMatchingBoth_whenAnotherConnectorOfKindHasNoStatus() throws Exception {
        // given
        var requestedKind = "SoftKeyStore";
        var requestedStatus = ConnectorStatus.CONNECTED;
        saveConnector("matching", requestedStatus, providedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, requestedKind));
        saveConnector("without-status", null, providedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, requestedKind));

        // when
        ResultActions response = mockMvc
                .perform(get(LIST_URL).param("kind", requestedKind).param("status", requestedStatus.getCode()));

        // then
        response.andExpectAll(status().isOk(), jsonPath("$[*].name", contains("matching")));
    }

    @Test
    void returnsConnectorsOfKind_whenAnotherConnectorHasNoKinds() throws Exception {
        // given
        var requestedKind = "SoftKeyStore";
        saveConnector("matching", ConnectorStatus.CONNECTED,
                providedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, requestedKind));
        saveConnector("without-kinds", ConnectorStatus.CONNECTED, missingKinds(FunctionGroupCode.CREDENTIAL_PROVIDER));

        // when
        ResultActions response = mockMvc.perform(get(LIST_URL).param("kind", requestedKind));

        // then
        response.andExpectAll(status().isOk(), jsonPath("$[*].name", contains("matching")));
    }

    @Test
    void returnsConnectorWithBothGroups_whenOnlyOneOfThemHasKinds() throws Exception {
        // given
        var requestedKind = "SoftKeyStore";
        var groupWithoutKinds = FunctionGroupCode.DISCOVERY_PROVIDER;
        var groupWithKind = FunctionGroupCode.CREDENTIAL_PROVIDER;
        saveConnector("two-groups", ConnectorStatus.CONNECTED, missingKinds(groupWithoutKinds),
                providedKind(groupWithKind, requestedKind));

        // when
        ResultActions response = mockMvc.perform(get(LIST_URL).param("kind", requestedKind));

        // then
        response
                .andExpectAll(status().isOk(), jsonPath("$[*].name", contains("two-groups")),
                        jsonPath("$[0].functionGroups[*].functionGroupCode",
                                containsInAnyOrder(groupWithoutKinds.getCode(), groupWithKind.getCode())),
                        jsonPath("$[0].functionGroups[?(@.functionGroupCode == '%s')].kinds",
                                groupWithoutKinds.getCode()).isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"unknownKind", "connected", "authorityProvider", ""})
    void returnsEmptyList_whenNoConnectorProvidesKind(String unprovidedKind) throws Exception {
        // given
        saveConnector("api-key", ConnectorStatus.CONNECTED,
                providedKind(FunctionGroupCode.AUTHORITY_PROVIDER, "ApiKey"));

        // when
        ResultActions response = mockMvc.perform(get(LIST_URL).param("kind", unprovidedKind));

        // then
        response.andExpectAll(status().isOk(), jsonPath("$", empty()));
    }

    @Test
    void returnsConnectorOnce_whenTwoOfItsFunctionGroupsProvideKind() throws Exception {
        // given
        var sharedKind = "SoftKeyStore";
        saveConnector("two-groups", ConnectorStatus.CONNECTED,
                providedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, sharedKind),
                providedKind(FunctionGroupCode.DISCOVERY_PROVIDER, sharedKind));

        // when
        ResultActions response = mockMvc.perform(get(LIST_URL).param("kind", sharedKind));

        // then
        response.andExpectAll(status().isOk(), jsonPath("$[*].name", contains("two-groups")));
    }

    @Test
    void returnsConnectorOnceWithBothAuthorityGroups_whenFilteredByAuthorityProvider() throws Exception {
        // given
        saveConnector("both-authorities", ConnectorStatus.CONNECTED,
                providedKind(FunctionGroupCode.AUTHORITY_PROVIDER, "ADCS"),
                providedKind(FunctionGroupCode.LEGACY_AUTHORITY_PROVIDER, "LegacyEjbca"),
                providedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, "ApiKey"));

        // when
        ResultActions response = mockMvc
                .perform(get(LIST_URL).param("functionGroup", FunctionGroupCode.AUTHORITY_PROVIDER.getCode()));

        // then
        response
                .andExpectAll(status().isOk(), jsonPath("$[*].name", contains("both-authorities")),
                        jsonPath("$[0].functionGroups[*].functionGroupCode",
                                containsInAnyOrder(FunctionGroupCode.AUTHORITY_PROVIDER.getCode(),
                                        FunctionGroupCode.LEGACY_AUTHORITY_PROVIDER.getCode())));
    }

    @ParameterizedTest
    @ValueSource(strings = {"ADCS", "LegacyEjbca"})
    void returnsConnectorOnceWithBothAuthorityGroups_whenEitherAuthorityGroupProvidesKind(String kindOfOneGroup)
            throws Exception {
        // given
        saveConnector("both-authorities", ConnectorStatus.CONNECTED,
                providedKind(FunctionGroupCode.AUTHORITY_PROVIDER, "ADCS"),
                providedKind(FunctionGroupCode.LEGACY_AUTHORITY_PROVIDER, "LegacyEjbca"));

        // when
        ResultActions response = mockMvc
                .perform(get(LIST_URL)
                        .param("functionGroup", FunctionGroupCode.AUTHORITY_PROVIDER.getCode())
                        .param("kind", kindOfOneGroup));

        // then
        response
                .andExpectAll(status().isOk(), jsonPath("$[*].name", contains("both-authorities")),
                        jsonPath("$[0].functionGroups[*].functionGroupCode",
                                containsInAnyOrder(FunctionGroupCode.AUTHORITY_PROVIDER.getCode(),
                                        FunctionGroupCode.LEGACY_AUTHORITY_PROVIDER.getCode())));
    }

    @Test
    void returnsConnectorWithOnlyLegacyGroup_whenFilteredByLegacyAuthorityProvider() throws Exception {
        // given
        var requestedGroup = FunctionGroupCode.LEGACY_AUTHORITY_PROVIDER;
        saveConnector("both-authorities", ConnectorStatus.CONNECTED,
                providedKind(FunctionGroupCode.AUTHORITY_PROVIDER, "ADCS"),
                providedKind(requestedGroup, "LegacyEjbca"));
        saveConnector("authority-only", ConnectorStatus.CONNECTED,
                providedKind(FunctionGroupCode.AUTHORITY_PROVIDER, "ADCS"));

        // when
        ResultActions response = mockMvc.perform(get(LIST_URL).param("functionGroup", requestedGroup.getCode()));

        // then
        response
                .andExpectAll(status().isOk(), jsonPath("$[*].name", contains("both-authorities")),
                        jsonPath("$[0].functionGroups[*].functionGroupCode", contains(requestedGroup.getCode())));
    }

    @Test
    void returnsConnectorWithOnlyMatchingGroup_whenFilteredByFunctionGroup() throws Exception {
        // given
        var requestedGroup = FunctionGroupCode.CREDENTIAL_PROVIDER;
        saveConnector("matching", ConnectorStatus.CONNECTED, providedKind(requestedGroup, "ApiKey"),
                providedKind(FunctionGroupCode.DISCOVERY_PROVIDER, "IP-Hostname"));
        saveConnector("other-group", ConnectorStatus.CONNECTED,
                providedKind(FunctionGroupCode.DISCOVERY_PROVIDER, "IP-Hostname"));

        // when
        ResultActions response = mockMvc.perform(get(LIST_URL).param("functionGroup", requestedGroup.getCode()));

        // then
        response
                .andExpectAll(status().isOk(), jsonPath("$[*].name", contains("matching")),
                        jsonPath("$[0].functionGroups[*].functionGroupCode", contains(requestedGroup.getCode())));
    }

    @Test
    void returnsConnectorsInStatus_whenFilteredByStatus() throws Exception {
        // given
        var requestedStatus = ConnectorStatus.OFFLINE;
        saveConnector("matching", requestedStatus, providedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, "ApiKey"));
        saveConnector("other-status", ConnectorStatus.CONNECTED,
                providedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, "ApiKey"));

        // when
        ResultActions response = mockMvc.perform(get(LIST_URL).param("status", requestedStatus.getCode()));

        // then
        response.andExpectAll(status().isOk(), jsonPath("$[*].name", contains("matching")));
    }

    @ParameterizedTest
    @CsvSource({
            "functionGroup, unknownGroup, Unknown function group code unknownGroup",
            "functionGroup, connected, Unknown function group code connected",
            "status, unknownStatus, Unknown Connector status unknownStatus",
            "status, authorityProvider, Unknown Connector status authorityProvider"})
    void rejectsWithUnprocessableContent_whenEnumFilterHasUnknownCode(String filter, String unknownCode,
            String expectedError) throws Exception {
        // given — a code that the filter's own enum does not define

        // when
        ResultActions response = mockMvc.perform(get(LIST_URL).param(filter, unknownCode));

        // then
        response.andExpectAll(status().isUnprocessableContent(), jsonPath("$", contains(expectedError)));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void saveConnector(String name, ConnectorStatus status, ProvidedKinds... providedKinds) {
        Connector connector = connectorRepository
                .save(aConnector()
                        .withGeneratedUuid()
                        .withName(name)
                        .withUrl("http://%s.test".formatted(name))
                        .withVersion(ConnectorVersion.V1)
                        .withStatus(status)
                        .build());
        for (ProvidedKinds provided : providedKinds) {
            FunctionGroup functionGroup = new FunctionGroup();
            functionGroup.setCode(provided.functionGroup());
            functionGroup.setName(provided.functionGroup().getCode());
            functionGroupRepository.save(functionGroup);

            Connector2FunctionGroup relation = new Connector2FunctionGroup();
            relation.setConnector(connector);
            relation.setFunctionGroup(functionGroup);
            relation.setKinds(provided.storedKinds());
            connector2FunctionGroupRepository.save(relation);
            connector.getFunctionGroups().add(relation);
        }
        connectorRepository.saveAndFlush(connector);
    }

    private static ProvidedKinds providedKind(FunctionGroupCode functionGroup, String kind) {
        return new ProvidedKinds(functionGroup, MetaDefinitions.serializeArrayString(List.of(kind)));
    }

    /** Kinds as Core stored them for a connector that did not name any. */
    private static ProvidedKinds missingKinds(FunctionGroupCode functionGroup) {
        return new ProvidedKinds(functionGroup, "null");
    }

    private record ProvidedKinds(FunctionGroupCode functionGroup, String storedKinds) {
    }
}
