package com.otilm.core.service.writer.cbom;

import com.otilm.core.dao.repository.cbom.CbomSyncSkipRepository;
import com.otilm.core.service.writer.Writer;
import java.time.OffsetDateTime;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * The retention sweep's batch delete, one transaction per batch. Each batch commits on its own, so its row locks are
 * released while the sweep keeps its lock transaction open.
 */
@Writer
public class CbomSyncSkipRetentionWriter {

    private final CbomSyncSkipRepository repository;

    public CbomSyncSkipRetentionWriter(CbomSyncSkipRepository repository) {
        this.repository = repository;
    }

    /** @return how many written-off rows older than the cutoff this batch removed, at most {@code batchSize} */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public int deleteWrittenOffBatch(OffsetDateTime cutoff, int batchSize) {
        return repository.deleteWrittenOffBefore(cutoff, batchSize);
    }
}
