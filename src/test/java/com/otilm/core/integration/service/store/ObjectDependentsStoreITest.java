package com.otilm.core.integration.service.store;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.v3.CustomAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.notification.RecipientType;
import com.otilm.core.dao.entity.AttributeContent2Object;
import com.otilm.core.dao.entity.AttributeContentItem;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.dao.entity.Comment;
import com.otilm.core.dao.entity.ComplianceProfile;
import com.otilm.core.dao.entity.ComplianceProfileAssociation;
import com.otilm.core.dao.entity.Group;
import com.otilm.core.dao.entity.GroupAssociation;
import com.otilm.core.dao.entity.OwnerAssociation;
import com.otilm.core.dao.entity.notifications.NotificationProfile;
import com.otilm.core.dao.entity.notifications.NotificationProfileVersion;
import com.otilm.core.dao.entity.notifications.PendingNotification;
import com.otilm.core.dao.entity.workflows.Trigger;
import com.otilm.core.dao.entity.workflows.TriggerAssociation;
import com.otilm.core.dao.entity.workflows.TriggerHistory;
import com.otilm.core.dao.repository.AttributeContent2ObjectRepository;
import com.otilm.core.dao.repository.AttributeContentItemRepository;
import com.otilm.core.dao.repository.AttributeDefinitionRepository;
import com.otilm.core.dao.repository.CommentRepository;
import com.otilm.core.dao.repository.ComplianceProfileAssociationRepository;
import com.otilm.core.dao.repository.ComplianceProfileRepository;
import com.otilm.core.dao.repository.GroupAssociationRepository;
import com.otilm.core.dao.repository.GroupRepository;
import com.otilm.core.dao.repository.OwnerAssociationRepository;
import com.otilm.core.dao.repository.notifications.NotificationProfileRepository;
import com.otilm.core.dao.repository.notifications.NotificationProfileVersionRepository;
import com.otilm.core.dao.repository.notifications.PendingNotificationRepository;
import com.otilm.core.dao.repository.workflows.TriggerAssociationRepository;
import com.otilm.core.dao.repository.workflows.TriggerHistoryRepository;
import com.otilm.core.dao.repository.workflows.TriggerRepository;
import com.otilm.core.service.store.ObjectDependentsStore;
import com.otilm.core.service.writer.CommentWriter;
import com.otilm.core.util.BaseSpringBootTest;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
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
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Each worker runs its own transaction on its own thread, because the advisory locks under test serialize separate
 * transactions only.
 */
class ObjectDependentsStoreITest extends BaseSpringBootTest {

    private static final List<String> DEPENDENT_TABLES = List
            .of("owner_association", "group_association", "comment", "compliance_profile_association",
                    "pending_notification", "attribute_content_2_object", "trigger_association");

    @Autowired
    private ObjectDependentsStore dependentsStore;

    @Autowired
    private CommentWriter commentWriter;

    @Autowired
    private GroupRepository groupRepository;

    @Autowired
    private OwnerAssociationRepository ownerAssociationRepository;

    @Autowired
    private GroupAssociationRepository groupAssociationRepository;

    @Autowired
    private CommentRepository commentRepository;

    @Autowired
    private ComplianceProfileRepository complianceProfileRepository;

    @Autowired
    private ComplianceProfileAssociationRepository complianceProfileAssociationRepository;

    @Autowired
    private NotificationProfileRepository notificationProfileRepository;

    @Autowired
    private NotificationProfileVersionRepository notificationProfileVersionRepository;

    @Autowired
    private PendingNotificationRepository pendingNotificationRepository;

    @Autowired
    private AttributeDefinitionRepository attributeDefinitionRepository;

    @Autowired
    private AttributeContentItemRepository attributeContentItemRepository;

    @Autowired
    private AttributeContent2ObjectRepository attributeContent2ObjectRepository;

    @Autowired
    private TriggerRepository triggerRepository;

    @Autowired
    private TriggerAssociationRepository triggerAssociationRepository;

    @Autowired
    private TriggerHistoryRepository triggerHistoryRepository;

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
    void removesEveryDependent_whenItsObjectIsPurged() {
        // given
        UUID purgedObjectUuid = newComplianceProfile().getUuid();
        seedEveryDependent(Resource.COMPLIANCE_PROFILE, purgedObjectUuid);

        // when
        purge(purgedObjectUuid);

        // then
        assertThat(countDependents(purgedObjectUuid)).allSatisfy((table, count) -> assertThat(count).isZero());
    }

    @Test
    void keepsTheDependents_whenAnotherObjectIsPurged() {
        // given
        UUID purgedObjectUuid = newComplianceProfile().getUuid();
        UUID keptObjectUuid = newComplianceProfile().getUuid();
        seedEveryDependent(Resource.COMPLIANCE_PROFILE, keptObjectUuid);

        // when
        purge(purgedObjectUuid);

        // then
        assertThat(countDependents(keptObjectUuid)).allSatisfy((table, count) -> assertThat(count).isOne());
    }

    @Test
    void keepsTheDependents_whenAnObjectOfAnotherResourceSharesTheUuid() {
        // given
        UUID sharedUuid = newComplianceProfile().getUuid();
        seedEveryDependent(Resource.CERTIFICATE, sharedUuid);

        // when
        purge(sharedUuid);

        // then
        assertThat(countDependents(sharedUuid)).allSatisfy((table, count) -> assertThat(count).isOne());
    }

    @Test
    void keepsTheTriggerHistory_whenItsAssociationIsPurged() {
        // given
        UUID purgedObjectUuid = newComplianceProfile().getUuid();
        UUID historyUuid = seedEveryDependent(Resource.COMPLIANCE_PROFILE, purgedObjectUuid);

        // when
        purge(purgedObjectUuid);

        // then
        assertThat(triggerHistoryRepository.findById(historyUuid))
                .get()
                .extracting(TriggerHistory::getTriggerAssociationUuid)
                .isNull();
    }

    @Test
    void removesTheRacingComment_whenItCommitsWhileThePurgeWaits() throws Exception {
        // given
        ComplianceProfile host = newComplianceProfile();
        CountDownLatch commentSaved = new CountDownLatch(1);
        CountDownLatch mayCommitComment = new CountDownLatch(1);
        Future<Comment> racingCreate = executor.submit(() -> transactionTemplate.execute(status -> {
            Comment saved = createComment(host.getUuid());
            commentSaved.countDown();
            await(mayCommitComment);
            return saved;
        }));
        await(commentSaved);

        // when
        Future<?> purgeOfHost = executor.submit(() -> purge(host.getUuid()));
        awaitAdvisoryLockWaiters(1);
        mayCommitComment.countDown();

        // then
        racingCreate.get(10, TimeUnit.SECONDS);
        purgeOfHost.get(10, TimeUnit.SECONDS);
        assertThat(commentRepository.existsByResourceAndObjectUuid(Resource.COMPLIANCE_PROFILE, host.getUuid()))
                .isFalse();
    }

    /**
     * Both purges queue behind a comment insert holding the first object's lock, which PostgreSQL then grants in queue
     * order. A purge locking the objects in the order given would wait for the lock the other purge holds.
     */
    @Test
    void finishesBothPurges_whenTheyNameTheSameObjectsInOppositeOrder() throws Exception {
        // given
        UUID firstObjectUuid = newComplianceProfile().getUuid();
        UUID secondObjectUuid = newComplianceProfile().getUuid();
        CountDownLatch commentSaved = new CountDownLatch(1);
        CountDownLatch mayCommitComment = new CountDownLatch(1);
        Future<Comment> heldCreate = executor.submit(() -> transactionTemplate.execute(status -> {
            Comment saved = createComment(firstObjectUuid);
            commentSaved.countDown();
            await(mayCommitComment);
            return saved;
        }));
        await(commentSaved);

        // when
        Future<?> forwardPurge = executor
                .submit(() -> transactionTemplate
                        .executeWithoutResult(status -> dependentsStore
                                .purge(Resource.COMPLIANCE_PROFILE, List.of(firstObjectUuid, secondObjectUuid))));
        awaitAdvisoryLockWaiters(1);
        Future<?> backwardPurge = executor
                .submit(() -> transactionTemplate
                        .executeWithoutResult(status -> dependentsStore
                                .purge(Resource.COMPLIANCE_PROFILE, List.of(secondObjectUuid, firstObjectUuid))));
        awaitAdvisoryLockWaiters(2);
        mayCommitComment.countDown();

        // then
        heldCreate.get(10, TimeUnit.SECONDS);
        forwardPurge.get(10, TimeUnit.SECONDS);
        backwardPurge.get(10, TimeUnit.SECONDS);
        assertThat(commentRepository.existsByResourceAndObjectUuid(Resource.COMPLIANCE_PROFILE, firstObjectUuid))
                .isFalse();
    }

    @Test
    void refusesToRun_whenNoTransactionIsActive() {
        // given — no transaction is active

        // when
        ThrowingCallable purgeWithoutTransaction = () -> dependentsStore
                .purge(Resource.COMPLIANCE_PROFILE, List.of(UUID.randomUUID()));

        // then
        assertThatThrownBy(purgeWithoutTransaction).isInstanceOf(IllegalTransactionStateException.class);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void purge(UUID objectUuid) {
        transactionTemplate
                .executeWithoutResult(
                        status -> dependentsStore.purge(Resource.COMPLIANCE_PROFILE, List.of(objectUuid)));
    }

    /** Returns the trigger history row that refers to the seeded trigger association. */
    private UUID seedEveryDependent(Resource resource, UUID objectUuid) {
        OwnerAssociation owner = new OwnerAssociation();
        owner.setResource(resource);
        owner.setObjectUuid(objectUuid);
        owner.setOwnerUuid(UUID.randomUUID());
        owner.setOwnerUsername("tst-owner");
        ownerAssociationRepository.saveAndFlush(owner);

        GroupAssociation membership = new GroupAssociation();
        membership.setResource(resource);
        membership.setObjectUuid(objectUuid);
        membership.setGroupUuid(newGroup().getUuid());
        groupAssociationRepository.saveAndFlush(membership);

        commentRepository.saveAndFlush(newComment(resource, objectUuid));

        ComplianceProfileAssociation complianceAssociation = new ComplianceProfileAssociation();
        complianceAssociation.setComplianceProfileUuid(newComplianceProfile().getUuid());
        complianceAssociation.setResource(resource);
        complianceAssociation.setObjectUuid(objectUuid);
        complianceProfileAssociationRepository.saveAndFlush(complianceAssociation);

        PendingNotification pending = new PendingNotification();
        pending.setNotificationProfileUuid(newNotificationProfile().getUuid());
        pending.setVersion(1);
        pending.setResource(resource);
        pending.setObjectUuid(objectUuid);
        pending.setLastSentAt(OffsetDateTime.now());
        pendingNotificationRepository.saveAndFlush(pending);

        attributeContent2ObjectRepository.saveAndFlush(newAttributeContent(resource, objectUuid));

        return seedTriggerAssociationWithHistory(resource, objectUuid);
    }

    private UUID seedTriggerAssociationWithHistory(Resource resource, UUID objectUuid) {
        Trigger trigger = new Trigger();
        trigger.setName("tst-trigger-" + UUID.randomUUID());
        trigger.setResource(resource);
        trigger = triggerRepository.saveAndFlush(trigger);

        TriggerAssociation association = new TriggerAssociation();
        association.setTriggerUuid(trigger.getUuid());
        association.setResource(resource);
        association.setObjectUuid(objectUuid);
        association = triggerAssociationRepository.saveAndFlush(association);

        TriggerHistory history = new TriggerHistory();
        history.setTriggerUuid(trigger.getUuid());
        history.setTriggerAssociationUuid(association.getUuid());
        history.setObjectUuid(objectUuid);
        history.setTriggeredAt(OffsetDateTime.now());
        return triggerHistoryRepository.saveAndFlush(history).getUuid();
    }

    private Map<String, Integer> countDependents(UUID objectUuid) {
        Map<String, Integer> countsByTable = new LinkedHashMap<>();
        for (String table : DEPENDENT_TABLES) {
            Integer count = jdbcTemplate
                    .queryForObject("SELECT count(*) FROM " + table + " WHERE object_uuid = ?", Integer.class,
                            objectUuid);
            countsByTable.put(table, count);
        }
        return countsByTable;
    }

    private Group newGroup() {
        Group group = new Group();
        group.setName("tst-group-" + UUID.randomUUID());
        return groupRepository.saveAndFlush(group);
    }

    private ComplianceProfile newComplianceProfile() {
        ComplianceProfile profile = new ComplianceProfile();
        profile.setName("tst-compliance-profile-" + UUID.randomUUID());
        return complianceProfileRepository.saveAndFlush(profile);
    }

    private NotificationProfile newNotificationProfile() {
        NotificationProfile profile = new NotificationProfile();
        profile.setName("tst-notification-profile-" + UUID.randomUUID());
        profile = notificationProfileRepository.saveAndFlush(profile);
        NotificationProfileVersion version = new NotificationProfileVersion();
        version.setNotificationProfileUuid(profile.getUuid());
        version.setVersion(1);
        version.setRecipientType(RecipientType.NONE);
        version.setFrequency(Duration.ofDays(1));
        notificationProfileVersionRepository.saveAndFlush(version);
        return profile;
    }

    private AttributeContent2Object newAttributeContent(Resource resource, UUID objectUuid) {
        UUID attributeUuid = UUID.randomUUID();
        CustomAttributeV3 attribute = new CustomAttributeV3();
        attribute.setUuid(attributeUuid.toString());
        attribute.setName("tst-custom-" + attributeUuid);
        attribute.setType(AttributeType.CUSTOM);
        attribute.setContentType(AttributeContentType.STRING);
        AttributeDefinition definition = new AttributeDefinition();
        definition.setName(attribute.getName());
        definition.setAttributeUuid(attributeUuid);
        definition.setLabel(attribute.getName());
        definition.setType(AttributeType.CUSTOM);
        definition.setContentType(AttributeContentType.STRING);
        definition.setDefinition(attribute);
        definition = attributeDefinitionRepository.saveAndFlush(definition);

        AttributeContentItem item = new AttributeContentItem();
        item.setAttributeDefinitionUuid(definition.getUuid());
        item.setJson(new StringAttributeContentV3(UUID.randomUUID().toString()));
        item = attributeContentItemRepository.saveAndFlush(item);

        AttributeContent2Object content = new AttributeContent2Object();
        content.setAttributeContentItemUuid(item.getUuid());
        content.setObjectType(resource);
        content.setObjectUuid(objectUuid);
        return content;
    }

    private static Comment newComment(Resource resource, UUID objectUuid) {
        Comment comment = new Comment();
        comment.setResource(resource);
        comment.setObjectUuid(objectUuid);
        comment.setAuthorUuid(UUID.randomUUID());
        comment.setAuthorUsername("tst-user");
        comment.setBody("A comment on the purged object");
        return comment;
    }

    private Comment createComment(UUID hostUuid) {
        try {
            return commentWriter.create(newComment(Resource.COMPLIANCE_PROFILE, hostUuid));
        } catch (NotFoundException e) {
            throw new IllegalStateException(e);
        }
    }

    private void awaitAdvisoryLockWaiters(long waiters) {
        Awaitility
                .await()
                .atMost(Duration.ofSeconds(10))
                .until(() -> jdbcTemplate
                        .queryForObject("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted",
                                Long.class) >= waiters);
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
