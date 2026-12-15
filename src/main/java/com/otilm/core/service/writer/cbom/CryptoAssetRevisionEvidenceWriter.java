package com.otilm.core.service.writer.cbom;

import com.otilm.core.cbom.asset.identity.IdentityRuleset;
import com.otilm.core.dao.repository.cbom.CryptoAssetRevisionEvidenceRepository;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class CryptoAssetRevisionEvidenceWriter {

    private final CryptoAssetRevisionEvidenceRepository revisionEvidence;

    public CryptoAssetRevisionEvidenceWriter(CryptoAssetRevisionEvidenceRepository revisionEvidence) {
        this.revisionEvidence = revisionEvidence;
    }

    @Transactional
    public void retain(UUID observed, UUID assessment, List<UUID> assets) {
        revisionEvidence.retain(observed, assessment, assets);
    }

    @Transactional
    public void assess(UUID assessment, List<String> completeLocations) {
        revisionEvidence.assess(assessment, completeLocations.toArray(String[]::new), IdentityRuleset.VERSION);
    }

    @Transactional
    public void removeForCbom(UUID cbomUuid) {
        revisionEvidence.removeObservations(cbomUuid);
        revisionEvidence.removeAssessment(cbomUuid);
    }
}
