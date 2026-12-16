package com.otilm.core.integration.events;

import com.otilm.api.model.core.certificate.CertificateEvent;
import com.otilm.api.model.core.certificate.CertificateEventStatus;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.workflows.EventStatus;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateEventHistory;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.workflows.EventHistory;
import com.otilm.core.dao.entity.workflows.TriggerHistoryRecord;
import com.otilm.core.dao.repository.CertificateEventHistoryRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.workflows.EventHistoryRepository;
import com.otilm.core.dao.repository.workflows.TriggerHistoryRecordRepository;
import com.otilm.core.events.handlers.CertificateUploadedEventHandler;
import com.otilm.core.helpers.CertificateGeneratorHelper;
import com.otilm.core.messaging.model.CertificateUploadEventMessageData;
import com.otilm.core.messaging.model.EventMessage;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.seeders.CertificateUploadTriggerSeeder;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.junit.jupiter.api.Named.named;

class CertificateUploadTriggerITest extends BaseSpringBootTest {

    @Autowired
    private CertificateUploadedEventHandler certificateUploadedEventHandler;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateEventHistoryRepository certificateEventHistoryRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private EventHistoryRepository eventHistoryRepository;
    @Autowired
    private TriggerHistoryRecordRepository triggerHistoryRecordRepository;
    @Autowired
    private CertificateUploadTriggerSeeder triggerSeeder;

    @Test
    void importsCertificateWithoutRaProfile_whenTriggerRaProfileSwitchIsRefused() throws Exception {
        // given
        var refusingRaProfile = new RaProfile();
        refusingRaProfile.setName("ra-profile-without-authority");
        refusingRaProfile = raProfileRepository.save(refusingRaProfile);
        triggerSeeder.seedSwitchRaProfileTrigger(refusingRaProfile.getUuid());
        X509Certificate x509 = CertificateGeneratorHelper.generateCACertificate(null, "CN=uploaded");

        // when
        certificateUploadedEventHandler.handleEvent(buildUploadMessage(x509));

        // then
        Optional<Certificate> uploaded = certificateRepository.findByFingerprint(CertificateUtil.getThumbprint(x509));
        assertThat(uploaded).isPresent();
        assertThat(uploaded.get().getRaProfileUuid()).isNull();
        assertThat(findRefusedRaProfileSwitches(uploaded.get()))
                .singleElement()
                .asString()
                .contains(refusingRaProfile.getName());
        assertThat(eventHistoryRepository.findAll())
                .extracting(EventHistory::getEvent, EventHistory::getStatus)
                .containsExactly(tuple(ResourceEvent.CERTIFICATE_UPLOADED, EventStatus.FINISHED));
        assertThat(triggerHistoryRecordRepository.findAll())
                .extracting(TriggerHistoryRecord::getMessage)
                .singleElement()
                .asString()
                .contains("Cannot switch RA profile", refusingRaProfile.getName());
    }

    @ParameterizedTest
    @MethodSource("refusedSetFieldTriggers")
    void importsCertificate_whenTriggerSetFieldExecutionIsRefused(TriggerSeeding seed) throws Exception {
        // given
        seed.into(triggerSeeder);
        X509Certificate x509 = CertificateGeneratorHelper.generateCACertificate(null, "CN=uploaded");

        // when
        certificateUploadedEventHandler.handleEvent(buildUploadMessage(x509));

        // then
        Optional<Certificate> uploaded = certificateRepository.findByFingerprint(CertificateUtil.getThumbprint(x509));
        assertThat(uploaded).isPresent();
        assertThat(eventHistoryRepository.findAll())
                .extracting(EventHistory::getEvent, EventHistory::getStatus)
                .containsExactly(tuple(ResourceEvent.CERTIFICATE_UPLOADED, EventStatus.FINISHED));
        assertThat(triggerHistoryRecordRepository.findAll())
                .extracting(TriggerHistoryRecord::getMessage)
                .singleElement()
                .asString()
                .isNotBlank();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Named<TriggerSeeding>> refusedSetFieldTriggers() {
        return Stream
                .of(named("group that does not exist", seeder -> seeder.seedSetGroupTrigger(UUID.randomUUID())),
                        named("owner the Auth service does not know",
                                seeder -> seeder.seedSetOwnerOfEveryUploadTrigger(UUID.randomUUID())),
                        named("custom attribute that does not exist",
                                seeder -> seeder.seedSetCustomAttributeTrigger("noSuchAttribute", "value")));
    }

    @FunctionalInterface
    private interface TriggerSeeding {
        void into(CertificateUploadTriggerSeeder seeder) throws Exception;
    }

    private static EventMessage buildUploadMessage(X509Certificate x509) throws Exception {
        return CertificateUploadedEventHandler
                .constructEventMessage(CertificateUploadEventMessageData
                        .builder()
                        .certificateContent(Base64.getEncoder().encodeToString(x509.getEncoded()))
                        .build());
    }

    private List<String> findRefusedRaProfileSwitches(Certificate certificate) {
        return certificateEventHistoryRepository
                .findByCertificateOrderByCreatedDesc(certificate)
                .stream()
                .filter(history -> history.getEvent() == CertificateEvent.UPDATE_RA_PROFILE
                        && history.getStatus() == CertificateEventStatus.FAILED)
                .map(CertificateEventHistory::getMessage)
                .toList();
    }
}
