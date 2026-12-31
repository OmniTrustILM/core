package com.otilm.core.service.writer.cbom;

import com.otilm.api.model.core.logging.Sensitive;
import com.otilm.core.cbom.asset.JsonColumnText;
import com.otilm.core.cbom.pqc.PqcVerdictTransition;
import com.otilm.core.cbom.pqc.PqcVerdictWrite;
import com.otilm.core.cbom.pqc.PqcVerdictWriteResult;
import com.otilm.core.dao.repository.cbom.CryptoAssetRepository;
import com.otilm.core.service.writer.Writer;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * The sweep's batch write, one transaction per batch. Each batch commits on its own, so its row locks are released
 * while the sweep keeps its lock transaction open.
 */
@Writer
public class CryptoAssetPqcVerdictWriter {

    private final CryptoAssetRepository assetRepository;

    public CryptoAssetPqcVerdictWriter(CryptoAssetRepository assetRepository) {
        this.assetRepository = assetRepository;
    }

    /**
     * @return one result per written row, in batch order -- fewer than were offered when another writer reached a row
     * after the sweep read it, which is normal
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public List<PqcVerdictWriteResult> applyStaleBatch(@Sensitive List<PqcVerdictWrite> batch) {
        List<PqcVerdictWriteResult> results = new ArrayList<>(batch.size());
        for (PqcVerdictWrite write : batch) {
            apply(write).ifPresent(results::add);
        }
        return results;
    }

    /**
     * One row in one transaction, for retrying a batch that rolled back. Without it a single row the database refuses
     * -- a constraint the rules have drifted past, a deadlock -- takes its whole batch down, and since the cursor
     * restarts at the nil uuid every sweep, that batch is reached first on every run and starves every stale row behind
     * it.
     *
     * @return empty if the guard refused the row
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public Optional<PqcVerdictWriteResult> applyStaleRow(@Sensitive PqcVerdictWrite write) {
        return apply(write);
    }

    private Optional<PqcVerdictWriteResult> apply(PqcVerdictWrite write) {
        PqcVerdictTransition transition = PqcVerdictTransition
                .decide(write.row().pqcVerdict(), write.row().pqcLastDecidedVerdict(), write.decision().verdict());
        int written = assetRepository
                .applyPqcVerdictIfStale(write.assetUuid(), write.rowVersion(), write.decision().verdict().name(),
                        write.decision().ruleId(), write.decision().reason(),
                        JsonColumnText.render(write.decision().evaluatedFields()),
                        write.decision().referencedAssetUuid(), write.referenceBasis(),
                        transition.lastDecidedVerdict() == null ? null : transition.lastDecidedVerdict().name());
        return written == 1
                ? Optional
                        .of(transition.toWriteResult(write.row(), write.decision().ruleId(), write.decision().reason()))
                : Optional.empty();
    }
}
