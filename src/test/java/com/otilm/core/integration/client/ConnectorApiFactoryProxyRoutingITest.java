package com.otilm.core.integration.client;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.clients.mq.ProxyClient;
import com.otilm.api.exception.NotSupportedException;
import com.otilm.api.model.core.connector.v2.ConnectorDetailDto;
import com.otilm.api.model.core.proxy.ProxyDto;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.client.CryptographyV2ApiClients;
import com.otilm.core.util.BaseSpringBootTest;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Set;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The test context runs with {@code proxy.enabled=true}, so every MQ client bean Core defines exists here. */
class ConnectorApiFactoryProxyRoutingITest extends BaseSpringBootTest {

    /** Interfaces has no MQ secret client, so a proxied secret provider's vault and secret calls are both refused. */
    private static final Set<String> GETTERS_WITHOUT_MQ_CLIENT = Set.of("getVaultApiClient", "getSecretApiClient");

    private static final String MQ_CLIENTS_PACKAGE = "com.otilm.api.clients.mq";

    @Autowired
    private ApplicationContext applicationContext;

    @MockitoBean
    private ProxyClient proxyClient;

    @ParameterizedTest
    @MethodSource("gettersWithMqClient")
    void returnsMqClient_whenConnectorIsProxied(Method getter) throws Exception {
        // given
        var proxiedConnector = buildProxiedConnector();

        // when
        Object client = getClient(getter, proxiedConnector);

        // then
        assertThat(client.getClass().getPackageName()).startsWith(MQ_CLIENTS_PACKAGE);
    }

    @ParameterizedTest
    @MethodSource("gettersWithoutMqClient")
    void throwsNotSupported_whenProxiedConnectorHasNoMqClient(Method getter) {
        // given
        var proxiedConnector = buildProxiedConnector();

        // when
        ThrowingCallable getClient = () -> getClient(getter, proxiedConnector);

        // then
        assertThatThrownBy(getClient).isInstanceOf(NotSupportedException.class);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    static Stream<Named<Method>> gettersWithMqClient() {
        return listConnectorClientGetters()
                .filter(getter -> !GETTERS_WITHOUT_MQ_CLIENT.contains(getter.getName()))
                .map(ConnectorApiFactoryProxyRoutingITest::nameAfterGetter);
    }

    static Stream<Named<Method>> gettersWithoutMqClient() {
        return listConnectorClientGetters()
                .filter(getter -> GETTERS_WITHOUT_MQ_CLIENT.contains(getter.getName()))
                .map(ConnectorApiFactoryProxyRoutingITest::nameAfterGetter);
    }

    private static Stream<Method> listConnectorClientGetters() {
        return Stream
                .of(ConnectorApiFactory.class, CryptographyV2ApiClients.class)
                .flatMap(holder -> Stream.of(holder.getDeclaredMethods()))
                .filter(method -> Modifier.isPublic(method.getModifiers()))
                .filter(method -> method.getParameterCount() == 1
                        && method.getParameterTypes()[0] == ApiClientConnectorInfo.class);
    }

    private static Named<Method> nameAfterGetter(Method getter) {
        return Named.of(getter.getDeclaringClass().getSimpleName() + "." + getter.getName(), getter);
    }

    private Object getClient(Method getter, ApiClientConnectorInfo connector) throws Exception {
        Object clientHolder = applicationContext.getBean(getter.getDeclaringClass());
        try {
            return getter.invoke(clientHolder, connector);
        } catch (InvocationTargetException e) {
            if (e.getCause() instanceof RuntimeException getterFailure) {
                throw getterFailure;
            }
            throw e;
        }
    }

    private static ApiClientConnectorInfo buildProxiedConnector() {
        ProxyDto proxy = new ProxyDto();
        proxy.setCode("routing-proxy");
        ConnectorDetailDto connector = new ConnectorDetailDto();
        connector.setName("proxied-connector");
        connector.setProxy(proxy);
        return connector;
    }
}
