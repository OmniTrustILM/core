package com.otilm.core.integration.service.store;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.OwnerAssociation;
import com.otilm.core.dao.repository.OwnerAssociationRepository;
import com.otilm.core.service.store.ObjectAssociationStore;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ObjectAssociationStoreITest extends BaseSpringBootTest {

    @Autowired
    private ObjectAssociationStore associationStore;

    @Autowired
    private OwnerAssociationRepository ownerAssociationRepository;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Test
    void savesTheOwner() {
        // given
        UUID objectUuid = UUID.randomUUID();
        UUID ownerUuid = UUID.randomUUID();
        var ownerUsername = "owner";

        // when
        new TransactionTemplate(transactionManager)
                .executeWithoutResult(status -> associationStore
                        .assignFirstOwner(Resource.SECRET, objectUuid, ownerUuid, ownerUsername));

        // then
        OwnerAssociation owner = ownerAssociationRepository.findByResourceAndObjectUuid(Resource.SECRET, objectUuid);
        assertThat(owner.getOwnerUuid()).isEqualTo(ownerUuid);
        assertThat(owner.getOwnerUsername()).isEqualTo(ownerUsername);
    }

    @Test
    void refusesToRun_whenNoTransactionIsActive() {
        // given
        UUID objectUuid = UUID.randomUUID();
        UUID ownerUuid = UUID.randomUUID();

        // when
        ThrowingCallable assignOwner = () -> associationStore
                .assignFirstOwner(Resource.SECRET, objectUuid, ownerUuid, "owner");

        // then
        assertThatThrownBy(assignOwner).isInstanceOf(IllegalTransactionStateException.class);
    }
}
