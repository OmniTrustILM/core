package com.otilm.core.integration.events.transaction;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.Comment;
import com.otilm.core.dao.entity.ComplianceProfile;
import com.otilm.core.dao.repository.CommentRepository;
import com.otilm.core.dao.repository.ComplianceProfileRepository;
import com.otilm.core.events.transaction.AfterCommit;
import com.otilm.core.service.writer.CommentWriter;
import com.otilm.core.util.BaseSpringBootTest;
import jakarta.persistence.EntityManagerFactory;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiConsumer;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;
import static org.junit.jupiter.params.provider.Arguments.arguments;

class AfterCommitITest extends BaseSpringBootTest {

    @Autowired
    private AfterCommit afterCommit;

    @Autowired
    private CommentWriter commentWriter;

    @Autowired
    private CommentRepository commentRepository;

    @Autowired
    private ComplianceProfileRepository complianceProfileRepository;

    @Autowired
    private EntityManagerFactory entityManagerFactory;

    @Autowired
    private PlatformTransactionManager transactionManager;

    private final List<String> steps = new ArrayList<>();
    private TransactionTemplate transaction;

    @BeforeEach
    void createTransactionTemplate() {
        transaction = new TransactionTemplate(transactionManager);
    }

    @ParameterizedTest
    @MethodSource("registrations")
    void runsTheFollowUpOnce_whenTheTransactionHasCommitted(BiConsumer<AfterCommit, Runnable> register) {
        // given — a transaction that is still open

        // when
        transaction.executeWithoutResult(status -> {
            register.accept(afterCommit, () -> steps.add("follow-up"));
            steps.add("end of the transaction");
        });

        // then
        assertThat(steps).containsExactly("end of the transaction", "follow-up");
    }

    @ParameterizedTest
    @MethodSource("registrations")
    void dropsTheFollowUp_whenTheTransactionRollsBack(BiConsumer<AfterCommit, Runnable> register) {
        // given — a transaction that is still open

        // when
        transaction.executeWithoutResult(status -> {
            register.accept(afterCommit, () -> steps.add("follow-up"));
            status.setRollbackOnly();
        });

        // then
        assertThat(steps).isEmpty();
    }

    @ParameterizedTest
    @MethodSource("registrations")
    void runsTheFollowUpAtOnce_whenNoTransactionIsActive(BiConsumer<AfterCommit, Runnable> register) {
        // given — no transaction

        // when
        register.accept(afterCommit, () -> steps.add("follow-up"));

        // then
        assertThat(steps).containsExactly("follow-up");
    }

    @ParameterizedTest
    @MethodSource("registrations")
    void bindsNoTransaction_whenTheFollowUpRuns(BiConsumer<AfterCommit, Runnable> register) {
        // given
        var transactionActive = new AtomicBoolean(true);
        var entityManagerBound = new AtomicBoolean(true);

        // when
        transaction.executeWithoutResult(status -> register.accept(afterCommit, () -> {
            transactionActive.set(TransactionSynchronizationManager.isActualTransactionActive());
            entityManagerBound.set(TransactionSynchronizationManager.hasResource(entityManagerFactory));
        }));

        // then
        assertThat(transactionActive).isFalse();
        assertThat(entityManagerBound).isFalse();
    }

    @ParameterizedTest
    @MethodSource("registrations")
    void commitsTheRowsOfAWriter_whenTheFollowUpCallsOne(BiConsumer<AfterCommit, Runnable> register) {
        // given
        UUID hostUuid = saveHost();

        // when
        transaction.executeWithoutResult(status -> register.accept(afterCommit, () -> writeComment(hostUuid)));

        // then
        assertThat(commentRepository.existsByResourceAndObjectUuid(Resource.COMPLIANCE_PROFILE, hostUuid)).isTrue();
    }

    @ParameterizedTest
    @MethodSource("loggingRegistrations")
    void logsTheFailureAndRunsTheRest_whenAFollowUpFails(BiConsumer<AfterCommit, Runnable> register) {
        // given
        var failure = new IllegalStateException("broker down");
        ListAppender<ILoggingEvent> log = startLog();

        // when
        try {
            transaction.executeWithoutResult(status -> {
                register.accept(afterCommit, () -> {
                    throw failure;
                });
                afterCommit.runLast(() -> steps.add("next follow-up"));
            });
        } finally {
            stopLog(log);
        }

        // then
        assertThat(steps).containsExactly("next follow-up");
        assertThat(log.list)
                .singleElement()
                .satisfies(event -> assertThat(event.getThrowableProxy().getMessage()).isEqualTo(failure.getMessage()));
    }

    @Test
    void returnsToTheCaller_whenAFollowUpFailsWithoutATransaction() {
        // given — no transaction

        // when
        afterCommit.run(() -> {
            throw new IllegalStateException("broker down");
        });
        steps.add("caller went on");

        // then
        assertThat(steps).containsExactly("caller went on");
    }

    @Test
    void throwsTheFailureAfterTheRest_whenRequiredFollowUpFails() {
        // given
        var failure = new IllegalStateException("broker down");

        // when
        ThrowingCallable commit = () -> transaction.executeWithoutResult(status -> {
            afterCommit.runLast(() -> steps.add("last"));
            afterCommit.runRequired("action", () -> {
                throw failure;
            });
            afterCommit.run(() -> steps.add("ordinary"));
        });

        // then
        assertThatThrownBy(commit).isSameAs(failure);
        assertThat(steps).containsExactly("ordinary", "last");
    }

    @Test
    void keepsTheCommittedRows_whenRequiredFollowUpFails() {
        // given
        var hostUuid = new AtomicReference<UUID>();

        // when
        ThrowingCallable commit = () -> transaction.executeWithoutResult(status -> {
            hostUuid.set(saveHost());
            afterCommit.runRequired("action", () -> {
                throw new IllegalStateException("broker down");
            });
        });

        // then
        assertThatThrownBy(commit).isInstanceOf(IllegalStateException.class);
        assertThat(complianceProfileRepository.existsById(hostUuid.get())).isTrue();
    }

    @Test
    void namesTheLostWorkInTheLog_whenRequiredFollowUpFails() {
        // given
        var lostWork = "issue certificate 42";
        ListAppender<ILoggingEvent> log = startLog();

        // when
        ThrowingCallable runRequired = () -> afterCommit.runRequired(lostWork, () -> {
            throw new IllegalStateException("broker down");
        });

        // then
        try {
            assertThatThrownBy(runRequired).isInstanceOf(IllegalStateException.class);
        } finally {
            stopLog(log);
        }
        assertThat(log.list)
                .singleElement()
                .satisfies(event -> assertThat(event.getFormattedMessage()).contains(lostWork));
    }

    @Test
    void registersOneSynchronization_whenATransactionHasManyFollowUps() {
        // given
        var registered = new AtomicInteger();

        // when
        transaction.executeWithoutResult(status -> {
            int before = TransactionSynchronizationManager.getSynchronizations().size();
            afterCommit.run(() -> steps.add("ordinary"));
            afterCommit.runOnce("key", () -> steps.add("keyed"));
            afterCommit.runLast(() -> steps.add("last"));
            registered.set(TransactionSynchronizationManager.getSynchronizations().size() - before);
        });

        // then
        assertThat(registered).hasValue(1);
    }

    @Test
    void runsTheFirstFollowUpOnly_whenATransactionRepeatsTheKey() {
        // given
        record Key(String cache) {
        }

        // when
        transaction.executeWithoutResult(status -> {
            afterCommit.runOnce(new Key("cache"), () -> steps.add("first"));
            afterCommit.runOnce(new Key("cache"), () -> steps.add("repeated"));
            afterCommit.runOnce(new Key("another cache"), () -> steps.add("other key"));
        });

        // then
        assertThat(steps).containsExactly("first", "other key");
    }

    @Test
    void runsTheFollowUpAgain_whenAnotherTransactionUsesTheKey() {
        // given
        var key = "cache";
        transaction.executeWithoutResult(status -> afterCommit.runOnce(key, () -> steps.add("first transaction")));

        // when
        transaction.executeWithoutResult(status -> afterCommit.runOnce(key, () -> steps.add("second transaction")));

        // then
        assertThat(steps).containsExactly("first transaction", "second transaction");
    }

    @Test
    void runsTheLastFollowUpAfterTheRest_whenItWasRegisteredFirst() {
        // given — a transaction that is still open

        // when
        transaction.executeWithoutResult(status -> {
            afterCommit.runLast(() -> steps.add("last"));
            afterCommit.run(() -> steps.add("ordinary"));
            afterCommit.runOnce("key", () -> steps.add("keyed"));
        });

        // then
        assertThat(steps).containsExactly("ordinary", "keyed", "last");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Arguments> loggingRegistrations() {
        return registrations().filter(arguments -> !arguments.get()[0].toString().equals("runRequired"));
    }

    private static Stream<Arguments> registrations() {
        BiConsumer<AfterCommit, Runnable> run = AfterCommit::run;
        BiConsumer<AfterCommit, Runnable> runRequired = (port, followUp) -> port.runRequired("subject", followUp);
        BiConsumer<AfterCommit, Runnable> runOnce = (port, followUp) -> port.runOnce("key", followUp);
        BiConsumer<AfterCommit, Runnable> runLast = AfterCommit::runLast;
        return Stream
                .of(arguments(named("run", run)), arguments(named("runRequired", runRequired)),
                        arguments(named("runOnce", runOnce)), arguments(named("runLast", runLast)));
    }

    private static ListAppender<ILoggingEvent> startLog() {
        ListAppender<ILoggingEvent> log = new ListAppender<>();
        log.start();
        portLogger().addAppender(log);
        return log;
    }

    private static void stopLog(ListAppender<ILoggingEvent> log) {
        portLogger().detachAppender(log);
    }

    private static Logger portLogger() {
        return (Logger) LoggerFactory.getLogger(AfterCommit.class);
    }

    private UUID saveHost() {
        ComplianceProfile host = new ComplianceProfile();
        host.setName("host-" + UUID.randomUUID());
        return complianceProfileRepository.saveAndFlush(host).getUuid();
    }

    private void writeComment(UUID hostUuid) {
        Comment comment = new Comment();
        comment.setResource(Resource.COMPLIANCE_PROFILE);
        comment.setObjectUuid(hostUuid);
        comment.setAuthorUuid(UUID.randomUUID());
        comment.setAuthorUsername("author");
        comment.setBody("written by follow-up");
        try {
            commentWriter.create(comment);
        } catch (NotFoundException e) {
            throw new IllegalStateException(e);
        }
    }
}
