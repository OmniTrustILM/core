package com.otilm.core.events.handlers;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.notification.RecipientType;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.evaluator.CertificateTriggerEvaluator;
import com.otilm.core.events.EventContext;
import com.otilm.core.messaging.model.EventMessage;
import com.otilm.core.messaging.model.NotificationMessage;
import com.otilm.core.messaging.model.NotificationRecipient;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;

/**
 * The owner of an uploaded certificate is stored after the upload commits, so the default notification cannot name its
 * recipients when it is published.
 */
@ExtendWith(MockitoExtension.class)
class CertificateUploadedEventHandlerNotificationTest {

    @Mock
    private ApplicationEventPublisher publisher;
    @Mock
    private CertificateRepository certificateRepository;
    @Mock
    private CertificateTriggerEvaluator triggerEvaluator;

    private CertificateUploadedEventHandler handler;

    @BeforeEach
    void createHandler() {
        handler = new CertificateUploadedEventHandler(certificateRepository, triggerEvaluator);
        handler.setApplicationEventPublisher(publisher);
    }

    @Test
    void publishesDefaultRecipientsForTheCertificate_whenTheUploadFinishes() {
        // given
        var certificateUuid = UUID.randomUUID();
        var certificate = aCertificate().withUuid(certificateUuid).withSubjectDn("CN=uploaded").build();
        var context = createContext(certificate);

        // when
        handler.sendFollowUpEventsNotifications(context);

        // then
        ArgumentCaptor<NotificationMessage> published = ArgumentCaptor.forClass(NotificationMessage.class);
        verify(publisher).publishEvent(published.capture());
        NotificationMessage message = published.getValue();
        assertThat(message.getEvent()).isEqualTo(ResourceEvent.CERTIFICATE_UPLOADED);
        assertThat(message.getObjectUuid()).isEqualTo(certificateUuid);
        assertThat(message.getNotificationProfileUuids()).isNull();
        assertThat(message.getRecipients())
                .singleElement()
                .extracting(NotificationRecipient::getRecipientType)
                .isEqualTo(RecipientType.DEFAULT);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private EventContext<Certificate> createContext(Certificate certificate) {
        var eventMessage = new EventMessage(ResourceEvent.CERTIFICATE_UPLOADED, Resource.CERTIFICATE,
                certificate.getUuid(), null);
        return new EventContext<>(eventMessage, triggerEvaluator, certificate, null);
    }
}
