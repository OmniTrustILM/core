package com.otilm.core.security.authn.client;

import com.otilm.api.clients.PlatformBaseApiClient;
import com.otilm.api.model.common.AuthenticationServiceExceptionDto;
import com.otilm.core.security.exception.AuthenticationServiceException;
import java.util.function.Function;
import org.apache.commons.lang3.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

@Component
public class PlatformBaseAuthenticationClient extends PlatformBaseApiClient {

    private static final Log logger = LogFactory.getLog(PlatformBaseAuthenticationClient.class);

    @Value("${auth-service.base-url}")
    private String authServiceBaseUrl;

    @Override
    protected String getServiceUrl() {
        return authServiceBaseUrl;
    }

    public PlatformBaseAuthenticationClient(String authServiceBaseUrl, WebClient client) {
        this.authServiceBaseUrl = authServiceBaseUrl;
        this.client = client;
    }

    public PlatformBaseAuthenticationClient() {
    }

    /**
     * Names the service URL even when it is the default one, since the base class ignores the error handler without it.
     */
    @Override
    public WebClient getClient(String customServiceUrl) {
        return super.getClient(customServiceUrl == null ? getServiceUrl() : customServiceUrl);
    }

    @Override
    protected Function<ClientResponse, Mono<ClientResponse>> getHttpExceptionHandler() {
        return response -> handleHttpExceptions(response)
                .doOnError(AuthenticationServiceException.class, PlatformBaseAuthenticationClient::logRefusal);
    }

    private static void logRefusal(AuthenticationServiceException refusal) {
        AuthenticationServiceExceptionDto detail = refusal.getException();
        logger
                .warn("Authentication service answered %d %s: %s"
                        .formatted(detail.getStatusCode(), detail.getCode(),
                                StringUtils.normalizeSpace(detail.getMessage())));
    }

    static Mono<ClientResponse> handleHttpExceptions(ClientResponse clientResponse) {

        if (clientResponse.statusCode().is5xxServerError()) {
            return clientResponse
                    .releaseBody()
                    .then(Mono
                            .error(new AuthenticationServiceException(clientResponse.statusCode().value(),
                                    "Internal Server Error from Auth Service")));
        }

        if (clientResponse.statusCode().isError()) {
            return clientResponse
                    .bodyToMono(String.class)
                    .flatMap(body -> Mono.error(new AuthenticationServiceException(body)));
        }

        return Mono.just(clientResponse);
    }
}
