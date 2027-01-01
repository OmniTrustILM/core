package com.otilm.core.service.handler.authority;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.writer.RaProfileWriter;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.slf4j.LoggerFactory;
import org.springframework.dao.QueryTimeoutException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthorityCertificateChainImporterTest {

    private final Logger importerLogger = (Logger) LoggerFactory.getLogger(AuthorityCertificateChainImporter.class);
    private final ListAppender<ILoggingEvent> logged = new ListAppender<>();

    @Mock
    private RaProfileRepository raProfileRepository;
    @Mock
    private AuthorityProviderAdapterFactory adapterFactory;
    @Mock
    private AttributeEngine attributeEngine;
    @Mock
    private CertificateInternalService certificateService;
    @Mock
    private RaProfileWriter raProfileWriter;
    @Mock
    private CertificateTypeHandlerRegistry typeHandlers;

    @InjectMocks
    private AuthorityCertificateChainImporter importer;

    @BeforeEach
    void captureLogs() {
        logged.start();
        importerLogger.addAppender(logged);
    }

    @AfterEach
    void releaseLogs() {
        importerLogger.detachAppender(logged);
        logged.stop();
    }

    @Test
    void logsTheExceptionClassWithoutItsMessage_whenTheRaProfileCannotBeRead() {
        // given
        var raProfileUuid = UUID.randomUUID();
        var failure = new QueryTimeoutException("canceling statement on ra_profile");
        when(raProfileRepository.findWithAuthorityByUuid(raProfileUuid)).thenThrow(failure);

        // when
        importer.importChain(raProfileUuid, UUID.randomUUID());

        // then
        assertThat(logged.list).singleElement().satisfies(warning -> {
            assertThat(warning.getLevel()).isEqualTo(Level.WARN);
            assertThat(warning.getThrowableProxy()).isNull();
            assertThat(warning.getFormattedMessage())
                    .contains(raProfileUuid.toString(), QueryTimeoutException.class.getName())
                    .doesNotContain(failure.getMessage());
        });
        verifyNoInteractions(adapterFactory, certificateService, raProfileWriter);
    }

    @Test
    void callsNoAuthority_whenTheRaProfileMovedToAnotherAuthority() {
        // given
        var raProfile = createRaProfileUnder(UUID.randomUUID());
        var authorityTheRequestWasAuthorizedFor = UUID.randomUUID();
        when(raProfileRepository.findWithAuthorityByUuid(raProfile.getUuid())).thenReturn(Optional.of(raProfile));

        // when
        importer.importChain(raProfile.getUuid(), authorityTheRequestWasAuthorizedFor);

        // then
        verifyNoInteractions(adapterFactory, attributeEngine, certificateService, raProfileWriter);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static RaProfile createRaProfileUnder(UUID authorityUuid) {
        var authority = new AuthorityInstanceReference();
        authority.setUuid(authorityUuid);
        var raProfile = new RaProfile();
        raProfile.setUuid(UUID.randomUUID());
        raProfile.setAuthorityInstanceReference(authority);
        return raProfile;
    }
}
