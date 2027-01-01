package com.otilm.core.service.writer;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.repository.CommentRepository;
import com.otilm.core.service.store.AdvisoryLocks;
import com.otilm.core.service.store.ObjectExistenceStore;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verifyNoInteractions;

@ExtendWith(MockitoExtension.class)
class CommentWriterTest {

    @Mock
    private CommentRepository commentRepository;

    @Mock
    private AdvisoryLocks advisoryLocks;

    @Mock
    private ObjectExistenceStore existenceStore;

    @Test
    void takesNoLockAndRunsNoStatement_whenNoHostsArePurged() {
        // given
        CommentWriter writer = new CommentWriter(commentRepository, advisoryLocks, existenceStore);

        // when
        int purged = writer.deleteAllForObjects(Resource.CERTIFICATE, List.of());

        // then
        assertThat(purged).isZero();
        verifyNoInteractions(advisoryLocks, commentRepository);
    }
}
