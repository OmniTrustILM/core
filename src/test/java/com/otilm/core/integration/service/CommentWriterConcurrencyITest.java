package com.otilm.core.integration.service;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.Comment;
import com.otilm.core.dao.entity.ComplianceProfile;
import com.otilm.core.dao.repository.CommentRepository;
import com.otilm.core.dao.repository.ComplianceProfileRepository;
import com.otilm.core.service.writer.CommentWriter;
import com.otilm.core.util.BaseSpringBootTest;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Each worker runs its own transaction on its own thread: the advisory-lock serialization under test only exists
 * between separate transactions, so nothing here may share the test-managed one.
 */
class CommentWriterConcurrencyITest extends BaseSpringBootTest {

    @Autowired
    private CommentWriter commentWriter;

    @Autowired
    private CommentRepository commentRepository;

    @Autowired
    private ComplianceProfileRepository complianceProfileRepository;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    private TransactionTemplate transactionTemplate;
    private ExecutorService executor;

    @BeforeEach
    void setUpConcurrency() {
        transactionTemplate = new TransactionTemplate(transactionManager);
        executor = Executors.newFixedThreadPool(3);
    }

    @AfterEach
    void shutDownExecutor() {
        executor.shutdownNow();
    }

    @Test
    void rejectsTheComment_whenItsHostIsMissing() {
        // given
        UUID missingHostUuid = UUID.randomUUID();

        // when
        ThrowingCallable createOnMissingHost = () -> commentWriter.create(newComment(missingHostUuid));

        // then
        assertThatThrownBy(createOnMissingHost).isInstanceOf(NotFoundException.class);
        assertThat(commentRepository.existsByResourceAndObjectUuid(Resource.COMPLIANCE_PROFILE, missingHostUuid))
                .isFalse();
    }

    @Test
    void removesTheRacingComment_whenThePurgeWaitsForItsCreate() throws Exception {
        // given
        ComplianceProfile host = newHost();
        CountDownLatch created = new CountDownLatch(1);
        CountDownLatch mayCommitCreate = new CountDownLatch(1);

        Future<Comment> creator = executor.submit(() -> transactionTemplate.execute(status -> {
            Comment saved = create(newComment(host.getUuid()));
            created.countDown();
            await(mayCommitCreate);
            return saved;
        }));

        assertThat(created.await(10, TimeUnit.SECONDS)).isTrue();

        // when
        Future<Integer> purger = executor.submit(() -> transactionTemplate.execute(status -> {
            int purged = commentWriter.deleteAllForObject(Resource.COMPLIANCE_PROFILE, host.getUuid());
            complianceProfileRepository.delete(host);
            return purged;
        }));

        awaitAdvisoryLockWaiter();
        mayCommitCreate.countDown();

        // then
        assertThat(creator.get(10, TimeUnit.SECONDS)).isNotNull();
        assertThat(purger.get(10, TimeUnit.SECONDS)).isEqualTo(1);
        assertThat(commentRepository.existsByResourceAndObjectUuid(Resource.COMPLIANCE_PROFILE, host.getUuid()))
                .isFalse();
    }

    @Test
    void removesBothComments_whenABulkPurgeWaitsForACreate() throws Exception {
        // given
        ComplianceProfile settled = newHost();
        ComplianceProfile raced = newHost();
        commentRepository.saveAndFlush(newComment(settled.getUuid()));
        CountDownLatch created = new CountDownLatch(1);
        CountDownLatch mayCommitCreate = new CountDownLatch(1);

        Future<Comment> creator = executor.submit(() -> transactionTemplate.execute(status -> {
            Comment saved = create(newComment(raced.getUuid()));
            created.countDown();
            await(mayCommitCreate);
            return saved;
        }));

        assertThat(created.await(10, TimeUnit.SECONDS)).isTrue();

        // when
        Future<Integer> purger = executor.submit(() -> transactionTemplate.execute(status -> {
            int purged = commentWriter
                    .deleteAllForObjects(Resource.COMPLIANCE_PROFILE, List.of(raced.getUuid(), settled.getUuid()));
            complianceProfileRepository.deleteAll(List.of(settled, raced));
            return purged;
        }));

        awaitAdvisoryLockWaiter();
        mayCommitCreate.countDown();

        // then
        assertThat(creator.get(10, TimeUnit.SECONDS)).isNotNull();
        assertThat(purger.get(10, TimeUnit.SECONDS)).isEqualTo(2);
        assertThat(commentRepository.existsByResourceAndObjectUuid(Resource.COMPLIANCE_PROFILE, settled.getUuid()))
                .isFalse();
        assertThat(commentRepository.existsByResourceAndObjectUuid(Resource.COMPLIANCE_PROFILE, raced.getUuid()))
                .isFalse();
    }

    /**
     * Both purges queue behind a create holding the first host's lock, which PostgreSQL then grants in queue order. A
     * purge locking its hosts in the order given would wait for a host the other purge holds, while holding the one the
     * other waits for.
     */
    @Test
    void finishesBothPurges_whenTheyNameTheHostsInOppositeOrder() throws Exception {
        // given
        ComplianceProfile first = newHost();
        ComplianceProfile second = newHost();
        CountDownLatch created = new CountDownLatch(1);
        CountDownLatch mayCommitCreate = new CountDownLatch(1);

        Future<Comment> creator = executor.submit(() -> transactionTemplate.execute(status -> {
            Comment saved = create(newComment(first.getUuid()));
            created.countDown();
            await(mayCommitCreate);
            return saved;
        }));

        assertThat(created.await(10, TimeUnit.SECONDS)).isTrue();

        // when
        Future<Integer> forward = executor
                .submit(() -> transactionTemplate
                        .execute(status -> commentWriter
                                .deleteAllForObjects(Resource.COMPLIANCE_PROFILE,
                                        List.of(first.getUuid(), second.getUuid()))));
        awaitLockWaiters("advisory", 1);
        Future<Integer> backward = executor
                .submit(() -> transactionTemplate
                        .execute(status -> commentWriter
                                .deleteAllForObjects(Resource.COMPLIANCE_PROFILE,
                                        List.of(second.getUuid(), first.getUuid()))));
        awaitLockWaiters("advisory", 2);
        mayCommitCreate.countDown();

        // then
        assertThat(creator.get(10, TimeUnit.SECONDS)).isNotNull();
        assertThat(forward.get(10, TimeUnit.SECONDS) + backward.get(10, TimeUnit.SECONDS)).isEqualTo(1);
        assertThat(commentRepository.existsByResourceAndObjectUuid(Resource.COMPLIANCE_PROFILE, first.getUuid()))
                .isFalse();
    }

    @Test
    void rejectsTheComment_whenItsHostPurgeCommitsFirst() throws Exception {
        // given
        ComplianceProfile host = newHost();
        CountDownLatch purged = new CountDownLatch(1);
        CountDownLatch mayCommitPurge = new CountDownLatch(1);

        Future<Integer> purger = executor.submit(() -> transactionTemplate.execute(status -> {
            int removed = commentWriter.deleteAllForObject(Resource.COMPLIANCE_PROFILE, host.getUuid());
            complianceProfileRepository.delete(host);
            purged.countDown();
            await(mayCommitPurge);
            return removed;
        }));

        assertThat(purged.await(10, TimeUnit.SECONDS)).isTrue();

        // when
        Future<Comment> creator = executor
                .submit(() -> transactionTemplate.execute(status -> create(newComment(host.getUuid()))));

        awaitAdvisoryLockWaiter();
        mayCommitPurge.countDown();
        ThrowingCallable awaitCreate = () -> creator.get(10, TimeUnit.SECONDS);

        // then
        assertThat(purger.get(10, TimeUnit.SECONDS)).isZero();
        assertThatThrownBy(awaitCreate).hasRootCauseInstanceOf(NotFoundException.class);
        assertThat(commentRepository.existsByResourceAndObjectUuid(Resource.COMPLIANCE_PROFILE, host.getUuid()))
                .isFalse();
        assertThat(complianceProfileRepository.findById(host.getUuid())).isEmpty();
    }

    @Test
    void rejectsTheSoleAuthorDeletion_whenAnotherUsersReplyCommitsFirst() throws Exception {
        // given
        ComplianceProfile host = newHost();
        Comment root = commentRepository.saveAndFlush(newComment(host.getUuid()));
        CountDownLatch replied = new CountDownLatch(1);
        CountDownLatch mayCommitReply = new CountDownLatch(1);

        // Once flushed, the reply's insert holds a key-share lock on the root until it commits
        Future<Comment> replier = executor.submit(() -> transactionTemplate.execute(status -> {
            Comment reply = newComment(host.getUuid());
            reply.setParentUuid(root.getUuid());
            Comment saved = create(reply);
            commentRepository.flush();
            replied.countDown();
            await(mayCommitReply);
            return saved;
        }));

        assertThat(replied.await(10, TimeUnit.SECONDS)).isTrue();

        // when
        Future<Object> deleter = executor.submit(() -> transactionTemplate.execute(status -> {
            deleteRootAsSoleAuthor(root);
            return null;
        }));

        awaitLockWaiter("transactionid");
        mayCommitReply.countDown();
        ThrowingCallable awaitDeletion = () -> deleter.get(10, TimeUnit.SECONDS);

        // then
        assertThat(replier.get(10, TimeUnit.SECONDS)).isNotNull();
        assertThatThrownBy(awaitDeletion).hasRootCauseInstanceOf(ValidationException.class);
        assertThat(commentRepository.findById(root.getUuid())).isPresent();
        assertThat(commentRepository.existsByParentUuidAndAuthorUuidNot(root.getUuid(), root.getAuthorUuid())).isTrue();
    }

    @Test
    void omitsTheReplyFromTheCascade_whenAnotherRequestDeletesItFirst() throws Exception {
        // given
        ComplianceProfile host = newHost();
        Comment root = commentRepository.saveAndFlush(newComment(host.getUuid()));
        Comment reply = newComment(host.getUuid());
        reply.setParentUuid(root.getUuid());
        UUID replyUuid = commentRepository.saveAndFlush(reply).getUuid();
        CountDownLatch replyDeleted = new CountDownLatch(1);
        CountDownLatch mayCommitReplyDeletion = new CountDownLatch(1);

        // The direct deletion holds the reply's row lock until it commits
        Future<Integer> replyDeleter = executor.submit(() -> transactionTemplate.execute(status -> {
            int deleted = commentWriter.delete(replyUuid);
            replyDeleted.countDown();
            await(mayCommitReplyDeletion);
            return deleted;
        }));

        assertThat(replyDeleted.await(10, TimeUnit.SECONDS)).isTrue();

        // when
        Future<List<Comment>> rootDeleter = executor.submit(() -> transactionTemplate.execute(status -> {
            try {
                return commentWriter.deleteRoot(root.getUuid(), null);
            } catch (NotFoundException e) {
                throw new IllegalStateException(e);
            }
        }));

        awaitLockWaiter("transactionid");
        mayCommitReplyDeletion.countDown();

        // then
        assertThat(replyDeleter.get(10, TimeUnit.SECONDS)).isEqualTo(1);
        assertThat(rootDeleter.get(10, TimeUnit.SECONDS)).isEmpty();
        assertThat(commentRepository.existsByResourceAndObjectUuid(Resource.COMPLIANCE_PROFILE, host.getUuid()))
                .isFalse();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private ComplianceProfile newHost() {
        ComplianceProfile host = new ComplianceProfile();
        host.setName("tst-host-" + UUID.randomUUID());
        return complianceProfileRepository.saveAndFlush(host);
    }

    private static Comment newComment(UUID objectUuid) {
        Comment comment = new Comment();
        comment.setResource(Resource.COMPLIANCE_PROFILE);
        comment.setObjectUuid(objectUuid);
        comment.setAuthorUuid(UUID.randomUUID());
        comment.setAuthorUsername("tst-user");
        comment.setBody("A racing comment");
        return comment;
    }

    private Comment create(Comment comment) {
        try {
            return commentWriter.create(comment);
        } catch (NotFoundException e) {
            throw new IllegalStateException(e);
        }
    }

    private void deleteRootAsSoleAuthor(Comment root) {
        try {
            commentWriter.deleteRoot(root.getUuid(), root.getAuthorUuid());
        } catch (NotFoundException e) {
            throw new IllegalStateException(e);
        }
    }

    private void awaitAdvisoryLockWaiter() {
        awaitLockWaiter("advisory");
    }

    /**
     * The interleaving under test only exists while the second worker sits in a lock wait, so the first worker must not
     * commit before that wait is observable in pg_locks; timing out here means the lock was never contended — the
     * serialization itself is broken, not the test. A row lock held by another transaction shows up as a wait on that
     * transaction's id.
     */
    private void awaitLockWaiter(String lockType) {
        awaitLockWaiters(lockType, 1);
    }

    private void awaitLockWaiters(String lockType, long waiters) {
        Awaitility
                .await()
                .atMost(Duration.ofSeconds(10))
                .until(() -> jdbcTemplate
                        .queryForObject("SELECT count(*) FROM pg_locks WHERE locktype = ? AND NOT granted", Long.class,
                                lockType) >= waiters);
    }

    private static void await(CountDownLatch latch) {
        try {
            if (!latch.await(10, TimeUnit.SECONDS)) {
                throw new IllegalStateException("Latch was not released in time");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }
}
