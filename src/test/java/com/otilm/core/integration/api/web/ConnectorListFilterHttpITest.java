package com.otilm.core.integration.api.web;

import com.jayway.jsonpath.JsonPath;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.connector.FunctionGroupCode;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.Connector2FunctionGroup;
import com.otilm.core.dao.entity.FunctionGroup;
import com.otilm.core.dao.repository.Connector2FunctionGroupRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.MetaDefinitions;
import com.otilm.core.util.seeders.FunctionGroupSeeder;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;

import static com.otilm.core.util.builders.ConnectorBuilder.aConnector;
import static org.assertj.core.api.Assertions.as;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.InstanceOfAssertFactories.MAP;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

@AutoConfigureMockMvc
class ConnectorListFilterHttpITest extends BaseSpringBootTest {

    private static final String LIST_URL = "/v1/connectors";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ConnectorRepository connectorRepository;

    @Autowired
    private FunctionGroupSeeder functionGroupSeeder;

    @Autowired
    private Connector2FunctionGroupRepository connector2FunctionGroupRepository;

    @Test
    void returnsConnectorsOfKind_whenFilteredByKind() throws Exception {
        // given
        var requestedKind = "SoftKeyStore";
        saveConnector("soft-connected", ConnectorStatus.CONNECTED,
                createProvidedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, requestedKind));
        saveConnector("soft-offline", ConnectorStatus.OFFLINE,
                createProvidedKind(FunctionGroupCode.DISCOVERY_PROVIDER, requestedKind));
        saveConnector("other-kind", ConnectorStatus.CONNECTED,
                createProvidedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, "ApiKey"));

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get(LIST_URL).param("kind", requestedKind))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
        assertThat(readConnectorNames(response)).containsExactlyInAnyOrder("soft-connected", "soft-offline");
    }

    @Test
    void returnsConnectorsMatchingBoth_whenFilteredByKindAndFunctionGroup() throws Exception {
        // given
        var requestedKind = "SoftKeyStore";
        var requestedGroup = FunctionGroupCode.CREDENTIAL_PROVIDER;
        saveConnector("matching", ConnectorStatus.CONNECTED, createProvidedKind(requestedGroup, requestedKind));
        saveConnector("other-group", ConnectorStatus.CONNECTED,
                createProvidedKind(FunctionGroupCode.DISCOVERY_PROVIDER, requestedKind));
        saveConnector("other-kind", ConnectorStatus.CONNECTED, createProvidedKind(requestedGroup, "ApiKey"));
        saveConnector("kind-in-other-group", ConnectorStatus.CONNECTED, createProvidedKind(requestedGroup, "ApiKey"),
                createProvidedKind(FunctionGroupCode.DISCOVERY_PROVIDER, requestedKind));

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get(LIST_URL).param("kind", requestedKind).param("functionGroup", requestedGroup.getCode()))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
        assertThat(readConnectorNames(response)).containsExactly("matching");
    }

    @Test
    void returnsConnectorsMatchingBoth_whenFilteredByKindAndStatus() throws Exception {
        // given
        var requestedKind = "SoftKeyStore";
        var requestedStatus = ConnectorStatus.CONNECTED;
        saveConnector("matching", requestedStatus,
                createProvidedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, requestedKind));
        saveConnector("other-status", ConnectorStatus.OFFLINE,
                createProvidedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, requestedKind));
        saveConnector("other-kind", requestedStatus,
                createProvidedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, "ApiKey"));

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get(LIST_URL).param("kind", requestedKind).param("status", requestedStatus.getCode()))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
        assertThat(readConnectorNames(response)).containsExactly("matching");
    }

    @Test
    void returnsConnectorsMatchingBoth_whenAnotherConnectorOfKindHasNoStatus() throws Exception {
        // given
        var requestedKind = "SoftKeyStore";
        var requestedStatus = ConnectorStatus.CONNECTED;
        saveConnector("matching", requestedStatus,
                createProvidedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, requestedKind));
        saveConnector("without-status", null, createProvidedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, requestedKind));

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get(LIST_URL).param("kind", requestedKind).param("status", requestedStatus.getCode()))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
        assertThat(readConnectorNames(response)).containsExactly("matching");
    }

    @Test
    void returnsConnectorsOfKind_whenAnotherConnectorHasNoKinds() throws Exception {
        // given
        var requestedKind = "SoftKeyStore";
        saveConnector("matching", ConnectorStatus.CONNECTED,
                createProvidedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, requestedKind));
        saveConnector("without-kinds", ConnectorStatus.CONNECTED,
                createMissingKinds(FunctionGroupCode.CREDENTIAL_PROVIDER));

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get(LIST_URL).param("kind", requestedKind))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
        assertThat(readConnectorNames(response)).containsExactly("matching");
    }

    @Test
    void returnsConnectorWithBothGroups_whenOnlyOneOfThemHasKinds() throws Exception {
        // given
        var requestedKind = "SoftKeyStore";
        var groupWithoutKinds = FunctionGroupCode.DISCOVERY_PROVIDER;
        var groupWithKind = FunctionGroupCode.CREDENTIAL_PROVIDER;
        saveConnector("two-groups", ConnectorStatus.CONNECTED, createMissingKinds(groupWithoutKinds),
                createProvidedKind(groupWithKind, requestedKind));

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get(LIST_URL).param("kind", requestedKind))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
        List<Map<String, Object>> storedWithoutKinds = JsonPath
                .read(response.getContentAsString(),
                        "$[0].functionGroups[?(@.functionGroupCode == '%s')]".formatted(groupWithoutKinds.getCode()));
        assertThat(readConnectorNames(response)).containsExactly("two-groups");
        assertThat(readFunctionGroupCodes(response))
                .containsExactlyInAnyOrder(groupWithoutKinds.getCode(), groupWithKind.getCode());
        assertThat(storedWithoutKinds).singleElement(as(MAP)).doesNotContainKey("kinds");
    }

    @ParameterizedTest
    @ValueSource(strings = {"unknownKind", "connected", "authorityProvider", ""})
    void returnsEmptyList_whenNoConnectorProvidesKind(String unprovidedKind) throws Exception {
        // given
        saveConnector("api-key", ConnectorStatus.CONNECTED,
                createProvidedKind(FunctionGroupCode.AUTHORITY_PROVIDER, "ApiKey"));

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get(LIST_URL).param("kind", unprovidedKind))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
        List<Object> connectors = JsonPath.read(response.getContentAsString(), "$");
        assertThat(connectors).isEmpty();
    }

    @Test
    void returnsConnectorOnce_whenTwoOfItsFunctionGroupsProvideKind() throws Exception {
        // given
        var sharedKind = "SoftKeyStore";
        saveConnector("two-groups", ConnectorStatus.CONNECTED,
                createProvidedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, sharedKind),
                createProvidedKind(FunctionGroupCode.DISCOVERY_PROVIDER, sharedKind));

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get(LIST_URL).param("kind", sharedKind))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
        assertThat(readConnectorNames(response)).containsExactly("two-groups");
    }

    @Test
    void returnsConnectorOnceWithBothAuthorityGroups_whenFilteredByAuthorityProvider() throws Exception {
        // given
        saveConnector("both-authorities", ConnectorStatus.CONNECTED,
                createProvidedKind(FunctionGroupCode.AUTHORITY_PROVIDER, "ADCS"),
                createProvidedKind(FunctionGroupCode.LEGACY_AUTHORITY_PROVIDER, "LegacyEjbca"),
                createProvidedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, "ApiKey"));

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get(LIST_URL).param("functionGroup", FunctionGroupCode.AUTHORITY_PROVIDER.getCode()))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
        assertThat(readConnectorNames(response)).containsExactly("both-authorities");
        assertThat(readFunctionGroupCodes(response))
                .containsExactlyInAnyOrder(FunctionGroupCode.AUTHORITY_PROVIDER.getCode(),
                        FunctionGroupCode.LEGACY_AUTHORITY_PROVIDER.getCode());
    }

    @ParameterizedTest
    @ValueSource(strings = {"ADCS", "LegacyEjbca"})
    void returnsConnectorOnceWithBothAuthorityGroups_whenEitherAuthorityGroupProvidesKind(String kindOfOneGroup)
            throws Exception {
        // given
        saveConnector("both-authorities", ConnectorStatus.CONNECTED,
                createProvidedKind(FunctionGroupCode.AUTHORITY_PROVIDER, "ADCS"),
                createProvidedKind(FunctionGroupCode.LEGACY_AUTHORITY_PROVIDER, "LegacyEjbca"));

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get(LIST_URL)
                        .param("functionGroup", FunctionGroupCode.AUTHORITY_PROVIDER.getCode())
                        .param("kind", kindOfOneGroup))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
        assertThat(readConnectorNames(response)).containsExactly("both-authorities");
        assertThat(readFunctionGroupCodes(response))
                .containsExactlyInAnyOrder(FunctionGroupCode.AUTHORITY_PROVIDER.getCode(),
                        FunctionGroupCode.LEGACY_AUTHORITY_PROVIDER.getCode());
    }

    @Test
    void returnsConnectorWithOnlyLegacyGroup_whenFilteredByLegacyAuthorityProvider() throws Exception {
        // given
        var requestedGroup = FunctionGroupCode.LEGACY_AUTHORITY_PROVIDER;
        saveConnector("both-authorities", ConnectorStatus.CONNECTED,
                createProvidedKind(FunctionGroupCode.AUTHORITY_PROVIDER, "ADCS"),
                createProvidedKind(requestedGroup, "LegacyEjbca"));
        saveConnector("authority-only", ConnectorStatus.CONNECTED,
                createProvidedKind(FunctionGroupCode.AUTHORITY_PROVIDER, "ADCS"));

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get(LIST_URL).param("functionGroup", requestedGroup.getCode()))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
        assertThat(readConnectorNames(response)).containsExactly("both-authorities");
        assertThat(readFunctionGroupCodes(response)).containsExactly(requestedGroup.getCode());
    }

    @Test
    void returnsConnectorWithOnlyMatchingGroup_whenFilteredByFunctionGroup() throws Exception {
        // given
        var requestedGroup = FunctionGroupCode.CREDENTIAL_PROVIDER;
        saveConnector("matching", ConnectorStatus.CONNECTED, createProvidedKind(requestedGroup, "ApiKey"),
                createProvidedKind(FunctionGroupCode.DISCOVERY_PROVIDER, "IP-Hostname"));
        saveConnector("other-group", ConnectorStatus.CONNECTED,
                createProvidedKind(FunctionGroupCode.DISCOVERY_PROVIDER, "IP-Hostname"));

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get(LIST_URL).param("functionGroup", requestedGroup.getCode()))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
        assertThat(readConnectorNames(response)).containsExactly("matching");
        assertThat(readFunctionGroupCodes(response)).containsExactly(requestedGroup.getCode());
    }

    @Test
    void returnsConnectorsInStatus_whenFilteredByStatus() throws Exception {
        // given
        var requestedStatus = ConnectorStatus.OFFLINE;
        saveConnector("matching", requestedStatus, createProvidedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, "ApiKey"));
        saveConnector("other-status", ConnectorStatus.CONNECTED,
                createProvidedKind(FunctionGroupCode.CREDENTIAL_PROVIDER, "ApiKey"));

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get(LIST_URL).param("status", requestedStatus.getCode()))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
        assertThat(readConnectorNames(response)).containsExactly("matching");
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
        MockHttpServletResponse response = mockMvc
                .perform(get(LIST_URL).param(filter, unknownCode))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT.value());
        List<String> errors = JsonPath.read(response.getContentAsString(), "$");
        assertThat(errors).containsExactly(expectedError);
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
            FunctionGroup functionGroup = functionGroupSeeder.seed(provided.functionGroup(), List.of());

            Connector2FunctionGroup relation = new Connector2FunctionGroup();
            relation.setConnector(connector);
            relation.setFunctionGroup(functionGroup);
            relation.setKinds(provided.storedKinds());
            connector2FunctionGroupRepository.save(relation);
            connector.getFunctionGroups().add(relation);
        }
        connectorRepository.saveAndFlush(connector);
    }

    private static List<String> readConnectorNames(MockHttpServletResponse response) throws Exception {
        return JsonPath.read(response.getContentAsString(), "$[*].name");
    }

    private static List<String> readFunctionGroupCodes(MockHttpServletResponse response) throws Exception {
        return JsonPath.read(response.getContentAsString(), "$[0].functionGroups[*].functionGroupCode");
    }

    private static ProvidedKinds createProvidedKind(FunctionGroupCode functionGroup, String kind) {
        return new ProvidedKinds(functionGroup, MetaDefinitions.serializeArrayString(List.of(kind)));
    }

    /** Kinds as Core stored them for a connector that did not name any. */
    private static ProvidedKinds createMissingKinds(FunctionGroupCode functionGroup) {
        return new ProvidedKinds(functionGroup, "null");
    }

    private record ProvidedKinds(FunctionGroupCode functionGroup, String storedKinds) {
    }
}
