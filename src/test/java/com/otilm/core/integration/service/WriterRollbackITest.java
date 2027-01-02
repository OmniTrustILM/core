package com.otilm.core.integration.service;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.Comment;
import com.otilm.core.dao.entity.ComplianceProfile;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.repository.ComplianceProfileRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.service.writer.CommentWriter;
import com.otilm.core.service.writer.ComplianceProfileAssociationWriter;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Checks that a writer which throws a checked exception also rolls back the transaction it joined. */
class WriterRollbackITest extends BaseSpringBootTest {

    @Autowired
    private CommentWriter commentWriter;

    @Autowired
    private ComplianceProfileAssociationWriter associationWriter;

    @Autowired
    private ComplianceProfileRepository complianceProfileRepository;

    @Autowired
    private RaProfileRepository raProfileRepository;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Test
    void rollsBack_whenTheHostOfANewCommentIsMissing() {
        // given
        Comment comment = new Comment();
        comment.setResource(Resource.COMPLIANCE_PROFILE);
        comment.setObjectUuid(UUID.randomUUID());

        // when
        boolean rolledBack = rollsBackOn(NotFoundException.class, () -> commentWriter.create(comment));

        // then
        assertThat(rolledBack).isTrue();
    }

    @Test
    void rollsBack_whenTheRootCommentToDeleteIsMissing() {
        // given
        var missingRootUuid = UUID.randomUUID();

        // when
        boolean rolledBack = rollsBackOn(NotFoundException.class,
                () -> commentWriter.deleteRoot(missingRootUuid, null));

        // then
        assertThat(rolledBack).isTrue();
    }

    @Test
    void rollsBack_whenTheObjectToAssociateIsMissing() {
        // given
        UUID complianceProfileUuid = saveComplianceProfile();
        var missingRaProfileUuid = UUID.randomUUID();

        // when
        boolean rolledBack = rollsBackOn(NotFoundException.class,
                () -> associationWriter.create(complianceProfileUuid, Resource.RA_PROFILE, missingRaProfileUuid));

        // then
        assertThat(rolledBack).isTrue();
    }

    @Test
    void rollsBack_whenTheAssociationExists() throws Exception {
        // given
        UUID complianceProfileUuid = saveComplianceProfile();
        UUID associatedRaProfileUuid = saveRaProfile();
        associationWriter.create(complianceProfileUuid, Resource.RA_PROFILE, associatedRaProfileUuid);

        // when
        boolean rolledBack = rollsBackOn(AlreadyExistException.class,
                () -> associationWriter.create(complianceProfileUuid, Resource.RA_PROFILE, associatedRaProfileUuid));

        // then
        assertThat(rolledBack).isTrue();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /** Calls the writer inside a transaction that swallows the exception and would commit. */
    private boolean rollsBackOn(Class<? extends Exception> expected, ThrowingCallable write) {
        var rollbackOnly = new AtomicBoolean();
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
            assertThatThrownBy(write).isInstanceOf(expected);
            rollbackOnly.set(status.isRollbackOnly());
            status.setRollbackOnly();
        });
        return rollbackOnly.get();
    }

    private UUID saveComplianceProfile() {
        ComplianceProfile profile = new ComplianceProfile();
        profile.setName("compliance-profile-" + UUID.randomUUID());
        return complianceProfileRepository.saveAndFlush(profile).getUuid();
    }

    private UUID saveRaProfile() {
        RaProfile raProfile = new RaProfile();
        raProfile.setName("ra-profile-" + UUID.randomUUID());
        return raProfileRepository.saveAndFlush(raProfile).getUuid();
    }
}
