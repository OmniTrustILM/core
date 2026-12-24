package com.otilm.core.service.store;

import jakarta.persistence.EntityManager;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.mockito.Mockito.verifyNoInteractions;

@ExtendWith(MockitoExtension.class)
class AdvisoryLocksTest {

    @Mock
    private EntityManager entityManager;

    @Test
    void runsNoStatement_whenThereAreNoKeysToLock() {
        // given
        var advisoryLocks = new AdvisoryLocks(entityManager);
        List<String> noKeys = List.of();

        // when
        advisoryLocks.lockAll(noKeys);

        // then
        verifyNoInteractions(entityManager);
    }
}
