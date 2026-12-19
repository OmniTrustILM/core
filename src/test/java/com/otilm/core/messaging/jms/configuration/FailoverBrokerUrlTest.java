package com.otilm.core.messaging.jms.configuration;

import java.net.URI;
import java.util.List;
import java.util.stream.Stream;
import org.apache.qpid.jms.JmsConnectionFactory;
import org.apache.qpid.jms.provider.failover.FailoverProvider;
import org.apache.qpid.jms.provider.failover.FailoverProviderFactory;
import org.apache.qpid.jms.util.PropertyUtil;
import org.apache.qpid.jms.util.URISupport;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;

class FailoverBrokerUrlTest {

    @ParameterizedTest(name = "{0}")
    @MethodSource("configuredAndResolvedUrls")
    void addsMissingFailoverBounds_whenResolvingTheConfiguredUrl(String brokerUrl, String expectedUrl) {
        // given — a configured broker URL and the URL it resolves to

        // when
        String resolved = FailoverBrokerUrl.resolve(brokerUrl);

        // then
        assertThat(resolved).isEqualTo(expectedUrl);
    }

    @Test
    void appliesTheBounds_whenQpidParsesTheResolvedUrl() throws Exception {
        // given
        var resolved = FailoverBrokerUrl.resolve("amqps://ns.servicebus.windows.net:5671?amqp.idleTimeout=120000");

        // when
        JmsConnectionFactory factory = new JmsConnectionFactory(resolved);
        FailoverProvider provider = (FailoverProvider) new FailoverProviderFactory()
                .createProvider(URI.create(resolved));

        // then
        assertThat(factory.getSendTimeout()).isEqualTo(15000);
        assertThat(factory.getRequestTimeout()).isEqualTo(15000);
        assertThat(provider.getMaxReconnectAttempts()).isEqualTo(20);
        assertThat(provider.getStartupMaxReconnectAttempts()).isEqualTo(1);
        assertThat(provider.getMaxReconnectDelay()).isEqualTo(10000);
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"TLSv1.2,TLSv1.3", "pass)word", "pa(ss"})
    void keepsTheOptionValue_whenQpidParsesAResolvedPlainUrl(String valueWithFailoverSyntax) throws Exception {
        // given
        var resolved = FailoverBrokerUrl.resolve("amqps://ns?transport.option=" + valueWithFailoverSyntax);

        // when
        List<URI> brokers = URISupport.parseComposite(URI.create(resolved)).getComponents();

        // then
        assertThat(brokers).hasSize(1);
        assertThat(PropertyUtil.parseQuery(brokers.getFirst()))
                .containsEntry("transport.option", valueWithFailoverSyntax);
    }

    @Test
    void keepsTheConfiguredSendTimeout_whenItsOptionNameIsEncoded() {
        // given
        var encodedSendTimeout = 5000;
        var resolved = FailoverBrokerUrl.resolve("amqps://ns?jms%2EsendTimeout=" + encodedSendTimeout);

        // when
        JmsConnectionFactory factory = new JmsConnectionFactory(resolved);

        // then
        assertThat(factory.getSendTimeout()).isEqualTo(encodedSendTimeout);
    }

    @Test
    void throwsIllegalArgument_whenTheFailoverGroupIsNotClosed() {
        // given
        var unclosedGroup = "failover:(amqps://ns?jms.clientID=node";

        // when
        ThrowingCallable resolve = () -> FailoverBrokerUrl.resolve(unclosedGroup);

        // then
        assertThatThrownBy(resolve).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("parenthesis");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Arguments> configuredAndResolvedUrls() {
        return Stream
                .of(Arguments
                        .of(named("plain URL", "amqps://ns.servicebus.windows.net"),
                                "failover:(amqps://ns.servicebus.windows.net)?failover.maxReconnectAttempts=20&failover.startupMaxReconnectAttempts=1&failover.maxReconnectDelay=10000&jms.sendTimeout=15000&jms.requestTimeout=15000"),
                        Arguments
                                .of(named("transport options stay on the nested URL",
                                        "amqps://ns.servicebus.windows.net:5671?amqp.idleTimeout=120000"),
                                        "failover:(amqps://ns.servicebus.windows.net:5671?amqp.idleTimeout=120000)?failover.maxReconnectAttempts=20&failover.startupMaxReconnectAttempts=1&failover.maxReconnectDelay=10000&jms.sendTimeout=15000&jms.requestTimeout=15000"),
                        Arguments
                                .of(named("jms and failover options move to the failover URL",
                                        "amqps://ns?amqp.idleTimeout=120000&jms.prefetchPolicy.all=0&failover.maxReconnectAttempts=5"),
                                        "failover:(amqps://ns?amqp.idleTimeout=120000)?jms.prefetchPolicy.all=0&failover.maxReconnectAttempts=5&failover.startupMaxReconnectAttempts=1&failover.maxReconnectDelay=10000&jms.sendTimeout=15000&jms.requestTimeout=15000"),
                        Arguments
                                .of(named("provider options move to the failover URL",
                                        "amqps://ns?amqp.idleTimeout=120000&provider.futureType=conservative"),
                                        "failover:(amqps://ns?amqp.idleTimeout=120000)?provider.futureType=conservative&failover.maxReconnectAttempts=20&failover.startupMaxReconnectAttempts=1&failover.maxReconnectDelay=10000&jms.sendTimeout=15000&jms.requestTimeout=15000"),
                        Arguments
                                .of(named("encoded option name is the option Qpid decodes it to",
                                        "failover:(amqps://ns)?jms%2EsendTimeout=-1"),
                                        "failover:(amqps://ns)?jms%2EsendTimeout=-1&failover.maxReconnectAttempts=20&failover.startupMaxReconnectAttempts=1&failover.maxReconnectDelay=10000&jms.requestTimeout=15000"),
                        Arguments
                                .of(named("failover URL without parentheses, whose options belong to the nested URL",
                                        "failover:amqps://ns?amqp.idleTimeout=120000&jms.sendTimeout=5000"),
                                        "failover:(amqps://ns?amqp.idleTimeout=120000)?jms.sendTimeout=5000&failover.maxReconnectAttempts=20&failover.startupMaxReconnectAttempts=1&failover.maxReconnectDelay=10000&jms.requestTimeout=15000"),
                        Arguments
                                .of(named(
                                        "comma in a plain URL is escaped, since failover reads a comma as a broker separator",
                                        "amqps://ns?transport.enabledProtocols=TLSv1.2,TLSv1.3"),
                                        "failover:(amqps://ns?transport.enabledProtocols=TLSv1.2%2CTLSv1.3)?failover.maxReconnectAttempts=20&failover.startupMaxReconnectAttempts=1&failover.maxReconnectDelay=10000&jms.sendTimeout=15000&jms.requestTimeout=15000"),
                        Arguments
                                .of(named(
                                        "parentheses in a plain URL are escaped, since failover reads them as the broker group",
                                        "amqps://ns?transport.trustStorePassword=(pass)word)"),
                                        "failover:(amqps://ns?transport.trustStorePassword=%28pass%29word%29)?failover.maxReconnectAttempts=20&failover.startupMaxReconnectAttempts=1&failover.maxReconnectDelay=10000&jms.sendTimeout=15000&jms.requestTimeout=15000"),
                        Arguments
                                .of(named("slashes after the failover scheme are dropped, as Qpid drops them",
                                        "failover://(amqps://ns)"),
                                        "failover:(amqps://ns)?failover.maxReconnectAttempts=20&failover.startupMaxReconnectAttempts=1&failover.maxReconnectDelay=10000&jms.sendTimeout=15000&jms.requestTimeout=15000"),
                        Arguments
                                .of(named("failover URL without options", "failover:(amqps://ns)"),
                                        "failover:(amqps://ns)?failover.maxReconnectAttempts=20&failover.startupMaxReconnectAttempts=1&failover.maxReconnectDelay=10000&jms.sendTimeout=15000&jms.requestTimeout=15000"),
                        Arguments
                                .of(named("failover URL keeps explicit values, including unlimited reconnects",
                                        "failover:(amqps://ns:5671?amqp.idleTimeout=120000)?failover.reconnectDelay=1000&failover.maxReconnectAttempts=-1"),
                                        "failover:(amqps://ns:5671?amqp.idleTimeout=120000)?failover.reconnectDelay=1000&failover.maxReconnectAttempts=-1&failover.startupMaxReconnectAttempts=1&failover.maxReconnectDelay=10000&jms.sendTimeout=15000&jms.requestTimeout=15000"),
                        Arguments
                                .of(named("parenthesis in an option value stays in that value",
                                        "failover:(amqps://ns)?jms.clientID=node(blue)"),
                                        "failover:(amqps://ns)?jms.clientID=node(blue)&failover.maxReconnectAttempts=20&failover.startupMaxReconnectAttempts=1&failover.maxReconnectDelay=10000&jms.sendTimeout=15000&jms.requestTimeout=15000"),
                        Arguments
                                .of(named("fully configured failover URL is unchanged",
                                        "failover:(amqps://a,amqps://b)?failover.maxReconnectAttempts=3&failover.startupMaxReconnectAttempts=2&failover.maxReconnectDelay=500&jms.sendTimeout=1000&jms.requestTimeout=2000"),
                                        "failover:(amqps://a,amqps://b)?failover.maxReconnectAttempts=3&failover.startupMaxReconnectAttempts=2&failover.maxReconnectDelay=500&jms.sendTimeout=1000&jms.requestTimeout=2000"));
    }
}
