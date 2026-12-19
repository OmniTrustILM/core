package com.otilm.core.integration.client;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.interfaces.client.v1.signing.SignatureFormattingSyncApiClient;
import com.otilm.api.interfaces.client.v2.signing.ContentSigningSyncApiClient;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.proxy.ProxyStatus;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.Proxy;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.ProxyRepository;
import com.otilm.core.util.BaseSpringBootTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import static org.assertj.core.api.Assertions.assertThat;

class ConnectorApiFactorySignatureFormattingITest extends BaseSpringBootTest {

    @Autowired
    private ConnectorApiFactory connectorApiFactory;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private ProxyRepository proxyRepository;

    @Test
    void returnsTheRestClient_whenTheConnectorHasNoProxy() {
        // given
        ApiClientConnectorInfo connector = aConnector(null);

        // when
        SignatureFormattingSyncApiClient client = connectorApiFactory.getTimestampingFormattingApiClient(connector);

        // then
        assertThat(client).isInstanceOf(com.otilm.api.clients.signing.SignatureFormattingApiClient.class);
    }

    @Test
    void returnsTheMqClient_whenTheConnectorHasAProxy() {
        // given
        ApiClientConnectorInfo connector = aConnector(aProxy());

        // when
        SignatureFormattingSyncApiClient client = connectorApiFactory.getTimestampingFormattingApiClient(connector);

        // then
        assertThat(client).isInstanceOf(com.otilm.api.clients.mq.signing.SignatureFormattingApiClient.class);
    }

    @Test
    void returnsTheRestV2FormattingClient_whenTheConnectorHasNoProxy() {
        // given
        ApiClientConnectorInfo connector = aConnector(null);

        // when
        com.otilm.api.interfaces.client.v2.signing.SignatureFormattingSyncApiClient client = connectorApiFactory
                .getSignatureFormattingApiClientV2(connector);

        // then
        assertThat(client).isInstanceOf(com.otilm.api.clients.signing.v2.SignatureFormattingApiClient.class);
    }

    @Test
    void returnsTheMqV2FormattingClient_whenTheConnectorHasAProxy() {
        // given
        ApiClientConnectorInfo connector = aConnector(aProxy());

        // when
        com.otilm.api.interfaces.client.v2.signing.SignatureFormattingSyncApiClient client = connectorApiFactory
                .getSignatureFormattingApiClientV2(connector);

        // then
        assertThat(client).isInstanceOf(com.otilm.api.clients.mq.signing.v2.SignatureFormattingApiClient.class);
    }

    @Test
    void returnsTheRestContentSigningClient_whenTheConnectorHasNoProxy() {
        // given
        ApiClientConnectorInfo connector = aConnector(null);

        // when
        ContentSigningSyncApiClient client = connectorApiFactory.getContentSigningApiClientV2(connector);

        // then
        assertThat(client).isInstanceOf(com.otilm.api.clients.signing.v2.ContentSigningApiClient.class);
    }

    @Test
    void returnsTheMqContentSigningClient_whenTheConnectorHasAProxy() {
        // given
        ApiClientConnectorInfo connector = aConnector(aProxy());

        // when
        ContentSigningSyncApiClient client = connectorApiFactory.getContentSigningApiClientV2(connector);

        // then
        assertThat(client).isInstanceOf(com.otilm.api.clients.mq.signing.v2.ContentSigningApiClient.class);
    }

    private ApiClientConnectorInfo aConnector(Proxy proxy) {
        Connector connector = new Connector();
        connector.setName("c");
        connector.setUrl("http://localhost");
        connector.setVersion(ConnectorVersion.V1);
        connector.setStatus(ConnectorStatus.CONNECTED);
        connector.setProxy(proxy);
        connectorRepository.save(connector);
        return connector.mapToDetailDto();
    }

    private Proxy aProxy() {
        Proxy proxy = new Proxy();
        proxy.setName("formattingProxy");
        proxy.setCode("FORMATTING_PROXY");
        proxy.setStatus(ProxyStatus.CONNECTED);
        return proxyRepository.save(proxy);
    }
}
