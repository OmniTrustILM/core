package com.otilm.core.certificate.type;

import com.otilm.api.model.core.certificate.CertificateRelationType;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateRelation;
import com.otilm.core.dao.entity.CertificateRelationId;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.CertificateRelationRepository;
import com.otilm.core.dao.repository.CvcCertificateRepository;
import com.otilm.core.util.CvcMutatedFixtures;
import java.lang.reflect.Method;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.transaction.annotation.Transactional;

import static com.otilm.core.util.CvcFixtures.read;
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

@ExtendWith(MockitoExtension.class)
class CvcRolloverRelatorTest {

    private static final String OLD_CVCA = "rollover-old-cvca.cvc-der";
    private static final String NEW_CVCA = "rollover-new-cvca.cvc-der";
    private static final String LINK = "rollover-link.cvc-der";
    private static final String SAME_REFERENCE_LINK = "link-same-reference.cvc-der";

    @Mock
    private CvcCertificateRepository cvcCertificateRepository;
    @Mock
    private CertificateRelationRepository certificateRelationRepository;

    private final CvcCertificateTypeHandler handler = new CvcCertificateTypeHandler();
    private CvcRolloverRelator relator;

    @BeforeEach
    void createTheRelator() {
        relator = new CvcRolloverRelator(cvcCertificateRepository, certificateRelationRepository);
    }

    @Test
    void relatesTheNewCvcaAndTheLinkToThePreviousCvca_whenTheLinkArrivesLast() {
        // given
        CvcCertificateEntity previous = createStoredCvc(OLD_CVCA);
        CvcCertificateEntity newCvca = createStoredCvc(NEW_CVCA);
        CvcCertificateEntity link = createStoredCvc(LINK);
        storeAll(previous, newCvca, link);

        // when
        relator.relate(link);

        // then
        assertThat(captureSavedRelations(2))
                .extracting(r -> r.getPredecessorCertificate().getUuid(), r -> r.getSuccessorCertificate().getUuid(),
                        CertificateRelation::getRelationType)
                .containsExactlyInAnyOrder(tuple(previous.getUuid(), link.getUuid(), CertificateRelationType.LINK),
                        tuple(previous.getUuid(), newCvca.getUuid(), CertificateRelationType.LINK));
    }

    @Test
    void relatesThemAlike_whenThePreviousCvcaArrivesLast() {
        // given
        CvcCertificateEntity previous = createStoredCvc(OLD_CVCA);
        CvcCertificateEntity newCvca = createStoredCvc(NEW_CVCA);
        CvcCertificateEntity link = createStoredCvc(LINK);
        storeAll(previous, newCvca, link);

        // when
        relator.relate(previous);

        // then
        assertThat(captureSavedRelations(2)).hasSize(2);
    }

    @Test
    void relatesThemAlike_whenTheNewCvcaArrivesLast() {
        // given
        CvcCertificateEntity previous = createStoredCvc(OLD_CVCA);
        CvcCertificateEntity newCvca = createStoredCvc(NEW_CVCA);
        CvcCertificateEntity link = createStoredCvc(LINK);
        storeAll(previous, newCvca, link);

        // when
        relator.relate(newCvca);

        // then
        assertThat(captureSavedRelations(2)).hasSize(2);
    }

    @Test
    void relatesOnlyTheLink_whenTheNewCvcaIsNotInTheInventoryYet() {
        // given
        CvcCertificateEntity previous = createStoredCvc(OLD_CVCA);
        CvcCertificateEntity link = createStoredCvc(LINK);
        storeAll(previous, link);

        // when
        relator.relate(link);

        // then
        assertThat(captureSavedRelations(1))
                .extracting(r -> r.getSuccessorCertificate().getUuid())
                .containsExactly(link.getUuid());
    }

    @Test
    void relatesNothing_whenThePreviousCvcaIsNotInTheInventoryYet() {
        // given
        CvcCertificateEntity newCvca = createStoredCvc(NEW_CVCA);
        CvcCertificateEntity link = createStoredCvc(LINK);
        storeAll(newCvca, link);

        // when
        relator.relate(link);

        // then
        verify(certificateRelationRepository, never()).save(any());
    }

    @Test
    void relatesNothing_whenThePreviousCvcaDidNotSignTheLink() {
        // given — the references and the key of the link are intact, but its signature does not verify
        CvcCertificateEntity previous = createStoredCvc(OLD_CVCA);
        CvcCertificateEntity damagedLink = createStoredCvc(CvcMutatedFixtures.certificateWithDamagedSignature(LINK));
        storeAll(previous, damagedLink);

        // when
        relator.relate(damagedLink);

        // then
        verify(certificateRelationRepository, never()).save(any());
    }

    @Test
    void relatesTheLinkBySignatureAndKey_whenTheRolloverKeptTheHolderReference() {
        // given — the link certificate has the holder reference of the previous one, and a new key
        CvcCertificateEntity previous = createStoredCvc(OLD_CVCA);
        CvcCertificateEntity sameReferenceLink = createStoredCvc(SAME_REFERENCE_LINK);
        storeAll(previous, sameReferenceLink);

        // when
        relator.relate(sameReferenceLink);

        // then
        assertThat(captureSavedRelations(1))
                .extracting(r -> r.getPredecessorCertificate().getUuid(), r -> r.getSuccessorCertificate().getUuid())
                .containsExactly(tuple(previous.getUuid(), sameReferenceLink.getUuid()));
    }

    @Test
    void createsNoRelationAgain_whenItExistsAlready() {
        // given
        CvcCertificateEntity previous = createStoredCvc(OLD_CVCA);
        CvcCertificateEntity newCvca = createStoredCvc(NEW_CVCA);
        CvcCertificateEntity link = createStoredCvc(LINK);
        storeAll(previous, newCvca, link);
        lenient().when(certificateRelationRepository.existsById(any(CertificateRelationId.class))).thenReturn(true);

        // when
        relator.relate(link);

        // then
        verify(certificateRelationRepository, never()).save(any());
    }

    @Test
    void relatesNothing_whenTheCertificateIsNotACvca() {
        // given
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der");

        // when
        relator.relate(terminal);

        // then
        verifyNoInteractions(certificateRelationRepository);
    }

    @Test
    void relatesNothing_whenTheCertificateIsNotACvc() {
        // given
        X509CertificateEntity x509 = new X509CertificateEntity();

        // when
        relator.relate(x509);

        // then
        verifyNoInteractions(cvcCertificateRepository, certificateRelationRepository);
    }

    @Test
    void joinsTheTransactionOfTheCaller_whenItRelatesACertificate() throws NoSuchMethodException {
        // given
        Method relate = CvcRolloverRelator.class.getMethod("relate", Certificate.class);

        // when
        Transactional transactional = AnnotatedElementUtils.findMergedAnnotation(relate, Transactional.class);

        // then
        assertThat(transactional).isNull();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private List<CertificateRelation> captureSavedRelations(int expected) {
        ArgumentCaptor<CertificateRelation> relations = ArgumentCaptor.forClass(CertificateRelation.class);
        verify(certificateRelationRepository, times(expected)).save(relations.capture());
        return relations.getAllValues();
    }

    private void storeAll(CvcCertificateEntity... certificates) {
        for (CvcCertificateEntity certificate : certificates) {
            lenient()
                    .when(cvcCertificateRepository.findByHolderReference(certificate.getHolderReference()))
                    .thenReturn(findEntitiesWithHolder(certificate.getHolderReference(), certificates));
            lenient()
                    .when(cvcCertificateRepository.findByAuthorityReference(certificate.getAuthorityReference()))
                    .thenReturn(findEntitiesWithAuthority(certificate.getAuthorityReference(), certificates));
        }
    }

    private static List<CvcCertificateEntity> findEntitiesWithHolder(String reference, CvcCertificateEntity[] all) {
        return List.of(all).stream().filter(c -> reference.equals(c.getHolderReference())).toList();
    }

    private static List<CvcCertificateEntity> findEntitiesWithAuthority(String reference, CvcCertificateEntity[] all) {
        return List.of(all).stream().filter(c -> reference.equals(c.getAuthorityReference())).toList();
    }

    private CvcCertificateEntity createStoredCvc(String sample) {
        return createStoredCvc(read(sample));
    }

    private CvcCertificateEntity createStoredCvc(byte[] encoded) {
        CvcCertificateEntity entity = (CvcCertificateEntity) handler
                .stampIssued(new CvcCertificateEntity(), handler.parseCertificate(encoded).orElseThrow());
        entity.setUuid(UUID.randomUUID());
        entity
                .setCertificateContent(
                        aCertificateContent().withContent(Base64.getEncoder().encodeToString(encoded)).build());
        return entity;
    }
}
