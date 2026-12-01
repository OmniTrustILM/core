package com.otilm.core.client;

import com.otilm.api.exception.NotSupportedException;
import com.otilm.api.model.core.connector.v2.ConnectorDetailDto;
import com.otilm.api.model.core.proxy.ProxyDto;
import java.util.Optional;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ConnectorApiFactoryClientSelectionTest {

    private static final Object REST_CLIENT = new Object();
    private static final Object MQ_CLIENT = new Object();

    @Test
    void returnsRestClient_whenConnectorIsDirect() {
        // given
        var directConnector = buildConnector("direct-connector", null);
        var proxyMessagingEnabled = true;

        // when
        Object client = ConnectorApiFactory
                .selectClient(directConnector, proxyMessagingEnabled, REST_CLIENT, Optional.of(MQ_CLIENT));

        // then
        assertThat(client).isSameAs(REST_CLIENT);
    }

    @Test
    void returnsMqClient_whenConnectorIsProxied() {
        // given
        var proxiedConnector = buildConnector("proxied-connector", "proxy-1");
        var proxyMessagingEnabled = true;

        // when
        Object client = ConnectorApiFactory
                .selectClient(proxiedConnector, proxyMessagingEnabled, REST_CLIENT, Optional.of(MQ_CLIENT));

        // then
        assertThat(client).isSameAs(MQ_CLIENT);
    }

    @Test
    void throwsNotSupported_whenProxiedConnectorHasNoMqClient() {
        // given
        var connectorName = "proxied-connector";
        var proxyCode = "proxy-1";
        var proxiedConnector = buildConnector(connectorName, proxyCode);
        var proxyMessagingEnabled = true;

        // when
        ThrowingCallable selectClient = () -> ConnectorApiFactory
                .selectClient(proxiedConnector, proxyMessagingEnabled, REST_CLIENT, Optional.empty());

        // then
        assertThatThrownBy(selectClient)
                .isInstanceOf(NotSupportedException.class)
                .hasMessageContaining(connectorName)
                .hasMessageContaining(proxyCode)
                .hasMessageNotContaining(REST_CLIENT.getClass().getName());
    }

    @Test
    void returnsRestClient_whenProxyMessagingIsDisabled() {
        // given
        var proxiedConnector = buildConnector("proxied-connector", "proxy-1");
        var proxyMessagingEnabled = false;

        // when
        Object client = ConnectorApiFactory
                .selectClient(proxiedConnector, proxyMessagingEnabled, REST_CLIENT, Optional.empty());

        // then
        assertThat(client).isSameAs(REST_CLIENT);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static ConnectorDetailDto buildConnector(String name, String proxyCode) {
        ConnectorDetailDto connector = new ConnectorDetailDto();
        connector.setName(name);
        if (proxyCode != null) {
            ProxyDto proxy = new ProxyDto();
            proxy.setCode(proxyCode);
            connector.setProxy(proxy);
        }
        return connector;
    }
}
