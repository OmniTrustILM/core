package com.otilm.core.integration.service;

import com.otilm.api.clients.mq.ProxyClient;
import com.otilm.api.model.client.connector.v2.ConnectorInterface;
import com.otilm.api.model.client.connector.v2.ConnectorInterfaceInfo;
import com.otilm.api.model.client.connector.v2.HealthInfo;
import com.otilm.api.model.client.connector.v2.HealthStatus;
import com.otilm.api.model.client.connector.v2.InfoResponse;
import com.otilm.api.model.core.connector.v2.ConnectorDetailDto;
import com.otilm.api.model.core.connector.v2.ConnectorInterfaceDto;
import com.otilm.api.model.core.connector.v2.ConnectorRequestDto;
import com.otilm.api.model.core.proxy.ProxyStatus;
import com.otilm.core.dao.entity.Proxy;
import com.otilm.core.dao.repository.ProxyRepository;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.v2.ConnectorExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import static com.otilm.core.util.builders.ConnectorInfoBuilder.aConnectorInfo;
import static com.otilm.core.util.builders.ConnectorRequestDtoBuilder.aV2ConnectorRequest;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** A v2 connector behind a proxy, at an address Core cannot reach, so every call must travel through the proxy. */
class ConnectorServiceV2ProxyITest extends BaseSpringBootTest {

    private static final String UNREACHABLE_URL = "http://proxied-connector.invalid:8080";
    private static final String INFO_PATH = "/v2/info";
    private static final String HEALTH_PATH = "/v2/health";

    @Autowired
    private ConnectorExternalService connectorService;

    @Autowired
    private ProxyRepository proxyRepository;

    @MockitoBean
    private ProxyClient proxyClient;

    private Proxy proxy;

    @BeforeEach
    void persistConnectedProxy() throws Exception {
        proxy = new Proxy();
        proxy.setName("v2-routing-proxy");
        proxy.setCode("V2_ROUTING_PROXY");
        proxy.setStatus(ProxyStatus.CONNECTED);
        proxy = proxyRepository.save(proxy);

        when(proxyClient.sendRequest(any(), eq(INFO_PATH), eq("GET"), isNull(), eq(InfoResponse.class)))
                .thenReturn(buildInfoResponse());
    }

    @Test
    void createsConnectorWithItsInterfaces_whenOnlyTheProxyReachesIt() throws Exception {
        // given
        ConnectorRequestDto request = buildProxiedConnectorRequest();

        // when
        ConnectorDetailDto created = connectorService.createConnector(request);

        // then
        assertThat(created.getInterfaces())
                .extracting(ConnectorInterfaceDto::getCode)
                .containsExactlyInAnyOrder(ConnectorInterface.INFO, ConnectorInterface.HEALTH,
                        ConnectorInterface.METRICS, ConnectorInterface.DISCOVERY);
        verify(proxyClient).sendRequest(any(), eq(INFO_PATH), eq("GET"), isNull(), eq(InfoResponse.class));
    }

    @Test
    void readsInfoThroughTheProxy_whenReconnecting() throws Exception {
        // given
        SecuredUUID connectorUuid = createProxiedConnector();
        clearInvocations(proxyClient);

        // when
        connectorService.reconnect(connectorUuid);

        // then
        verify(proxyClient).sendRequest(any(), eq(INFO_PATH), eq("GET"), isNull(), eq(InfoResponse.class));
    }

    @Test
    void returnsHealthFromTheProxy_whenCheckingHealth() throws Exception {
        // given
        var proxiedHealth = new HealthInfo();
        proxiedHealth.setStatus(HealthStatus.UP);
        when(proxyClient.sendRequest(any(), eq(HEALTH_PATH), eq("GET"), isNull(), eq(HealthInfo.class)))
                .thenReturn(proxiedHealth);
        SecuredUUID connectorUuid = createProxiedConnector();

        // when
        HealthInfo health = connectorService.checkHealth(connectorUuid);

        // then
        assertThat(health.getStatus()).isEqualTo(proxiedHealth.getStatus());
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private SecuredUUID createProxiedConnector() throws Exception {
        ConnectorDetailDto created = connectorService.createConnector(buildProxiedConnectorRequest());
        return SecuredUUID.fromString(created.getUuid());
    }

    private ConnectorRequestDto buildProxiedConnectorRequest() {
        ConnectorRequestDto request = aV2ConnectorRequest()
                .withName("proxied-v2-connector")
                .withUrl(UNREACHABLE_URL)
                .build();
        request.setProxyUuid(proxy.getUuid().toString());
        return request;
    }

    private static InfoResponse buildInfoResponse() {
        List<ConnectorInterfaceInfo> interfaces = Stream
                .of(ConnectorInterface.INFO, ConnectorInterface.HEALTH, ConnectorInterface.METRICS,
                        ConnectorInterface.DISCOVERY)
                .map(ConnectorServiceV2ProxyITest::buildInterfaceInfo)
                .toList();
        InfoResponse response = new InfoResponse();
        response.setConnector(aConnectorInfo().build());
        response.setInterfaces(interfaces);
        return response;
    }

    private static ConnectorInterfaceInfo buildInterfaceInfo(ConnectorInterface code) {
        ConnectorInterfaceInfo info = new ConnectorInterfaceInfo();
        info.setCode(code);
        info.setVersion("v2");
        info.setFeatures(List.of());
        return info;
    }
}
