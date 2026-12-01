package com.otilm.core.integration.service;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.model.core.certificate.CertificateRelationType;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.core.certificate.type.CvcCertificateTypeHandler;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateRelation;
import com.otilm.core.dao.repository.CertificateRelationRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.CertificateUploadService;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.Base64;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.annotation.Transactional;

import static com.otilm.core.util.CvcFixtures.read;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

@Transactional
class CvcRolloverRelationITest extends BaseSpringBootTest {

    private static final String OLD_CVCA = "rollover-old-cvca.cvc-der";
    private static final String NEW_CVCA = "rollover-new-cvca.cvc-der";
    private static final String LINK = "rollover-link.cvc-der";

    @Autowired
    private CertificateUploadService uploadService;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateRelationRepository certificateRelationRepository;
    @Autowired
    private CvcCertificateTypeHandler handler;
    @Autowired
    private CertificateInternalService certificateService;

    @ParameterizedTest
    @MethodSource("arrivalOrders")
    void relatesTheNewCvcaAndTheLinkToThePreviousCvca_whenTheCertificatesAreUploadedInAnyOrder(String first,
            String second, String third) throws Exception {
        // given
        Certificate previous = null;

        // when
        for (String sample : List.of(first, second, third)) {
            Certificate uploaded = upload(sample);
            previous = OLD_CVCA.equals(sample) ? uploaded : previous;
        }

        // then
        Certificate newCvca = findStored(NEW_CVCA);
        Certificate link = findStored(LINK);
        assertThat(certificateRelationRepository.findAll())
                .filteredOn(relation -> relation.getRelationType() == CertificateRelationType.LINK)
                .extracting(r -> r.getPredecessorCertificate().getUuid(), r -> r.getSuccessorCertificate().getUuid())
                .containsExactlyInAnyOrder(tuple(previous.getUuid(), newCvca.getUuid()),
                        tuple(previous.getUuid(), link.getUuid()));
    }

    @ParameterizedTest
    @MethodSource("arrivalOrders")
    void createsEachRelationOnce_whenTheCertificatesAreUploadedAgainInAnotherOrder(String first, String second,
            String third) throws Exception {
        // given
        upload(first);
        upload(second);
        upload(third);
        List<CertificateRelation> before = certificateRelationRepository.findAll();

        // when — the same certificates arrive from another source
        for (String sample : List.of(third, second, first)) {
            try {
                uploadService.upload(Base64.getEncoder().encodeToString(read(sample)), List.of(), true);
            } catch (AlreadyExistException alreadyThere) {
                // an existing certificate is neither stored nor related again
            }
        }

        // then
        assertThat(certificateRelationRepository.findAll()).hasSameSizeAs(before);
    }

    @Test
    void relatesTheRolloverCertificates_whenTheLastOneIsStoredWithoutTheUpload() throws Exception {
        // given
        Certificate previous = upload(OLD_CVCA);
        upload(NEW_CVCA);

        // when
        Certificate link = certificateService
                .createCertificate(Base64.getEncoder().encodeToString(read(LINK)), CertificateType.CVC);

        // then
        assertThat(certificateRelationRepository.findAll())
                .filteredOn(relation -> relation.getRelationType() == CertificateRelationType.LINK)
                .extracting(r -> r.getPredecessorCertificate().getUuid(), r -> r.getSuccessorCertificate().getUuid())
                .contains(tuple(previous.getUuid(), link.getUuid()));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Arguments> arrivalOrders() {
        return Stream
                .of(Arguments.of(OLD_CVCA, NEW_CVCA, LINK), Arguments.of(LINK, NEW_CVCA, OLD_CVCA),
                        Arguments.of(NEW_CVCA, LINK, OLD_CVCA), Arguments.of(NEW_CVCA, OLD_CVCA, LINK));
    }

    private Certificate upload(String sample) throws Exception {
        uploadService.upload(Base64.getEncoder().encodeToString(read(sample)), List.of(), true);
        return findStored(sample);
    }

    private Certificate findStored(String sample) {
        String fingerprint = handler.parseCertificate(read(sample)).orElseThrow().properties().fingerprint();
        return certificateRepository.findByFingerprint(fingerprint).orElseThrow();
    }
}
