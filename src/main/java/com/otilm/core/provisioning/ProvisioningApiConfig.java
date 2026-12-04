package com.otilm.core.provisioning;

import com.otilm.core.config.http.PlatformHttpClients;
import com.otilm.core.serialization.ObjectMapperFactory;
import java.nio.charset.StandardCharsets;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.BufferingClientHttpRequestFactory;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.http.converter.json.MappingJackson2HttpMessageConverter;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.support.RestClientAdapter;
import org.springframework.web.service.invoker.HttpServiceProxyFactory;

/**
 * Configuration for the provisioning API clients.
 */
@Configuration
@EnableConfigurationProperties(ProvisioningApiProperties.class)
@RequiredArgsConstructor
public class ProvisioningApiConfig {

    private static final String TRUSTED_CERTIFICATES_PATH = "/trusted-certificates";

    private final ProvisioningApiProperties provisioningApiProperties;

    private static String bodyForLog(byte[] body, boolean sizeOnly) {
        return sizeOnly ? body.length + " bytes" : new String(body, StandardCharsets.UTF_8);
    }

    @Bean
    public ClientHttpRequestInterceptor provisioningHttpLoggingInterceptor() {
        Logger log = LoggerFactory.getLogger(ProvisioningApiConfig.class.getPackageName() + ".http");
        return (request, body, execution) -> {
            log.info(">>> {} {}", request.getMethod(), request.getURI());
            // a trusted certificate's stored content is what was uploaded, which can carry a private key
            boolean trustedCertificates = request.getURI().getPath().contains(TRUSTED_CERTIFICATES_PATH);
            if (log.isDebugEnabled() && body.length > 0) {
                log.debug(">>> Body: {}", bodyForLog(body, trustedCertificates));
            }

            ClientHttpResponse response = execution.execute(request, body);

            log.info("<<< {}", response.getStatusCode());
            if (log.isDebugEnabled()) {
                byte[] responseBody = response.getBody().readAllBytes();
                if (responseBody.length > 0) {
                    log.debug("<<< Body: {}", bodyForLog(responseBody, trustedCertificates));
                }
            }

            return response;
        };
    }

    @Bean
    @SuppressWarnings("removal")
    public RestClient provisioningRestClient(ClientHttpRequestInterceptor provisioningHttpLoggingInterceptor) {
        HttpClientSettings settings = HttpClientSettings
                .defaults()
                .withConnectTimeout(provisioningApiProperties.connectTimeout())
                .withReadTimeout(provisioningApiProperties.readTimeout());

        ClientHttpRequestFactory factory = PlatformHttpClients.requestFactoryBuilder().build(settings);

        return RestClient
                .builder()
                .baseUrl(provisioningApiProperties.url())
                .requestFactory(new BufferingClientHttpRequestFactory(factory))
                .defaultHeader("X-API-Key", provisioningApiProperties.apiKey())
                .requestInterceptor(provisioningHttpLoggingInterceptor)
                .configureMessageConverters(
                        converters -> converters
                                .registerDefaults()
                                .withJsonConverter(new MappingJackson2HttpMessageConverter(
                                        ObjectMapperFactory.restClientDefault())))
                .build();
    }

    @Bean
    public ProxyProvisioningApiClient proxyProvisioningApiClient(RestClient provisioningRestClient) {
        HttpServiceProxyFactory httpServiceProxyFactory = HttpServiceProxyFactory
                .builderFor(RestClientAdapter.create(provisioningRestClient))
                .build();
        return httpServiceProxyFactory.createClient(ProxyProvisioningApiClient.class);
    }

    @Bean
    public TrustedCertificateProvisioningApiClient trustedCertificateProvisioningApiClient(
            RestClient provisioningRestClient) {
        HttpServiceProxyFactory httpServiceProxyFactory = HttpServiceProxyFactory
                .builderFor(RestClientAdapter.create(provisioningRestClient))
                .build();
        return httpServiceProxyFactory.createClient(TrustedCertificateProvisioningApiClient.class);
    }
}
