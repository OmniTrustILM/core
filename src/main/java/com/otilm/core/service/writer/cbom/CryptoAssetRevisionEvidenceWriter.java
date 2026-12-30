package com.otilm.core.service.writer.cbom;

import com.otilm.core.cbom.asset.identity.IdentityRuleset;
import com.otilm.core.dao.repository.cbom.CryptoAssetRevisionEvidenceRepository;
import com.otilm.core.service.writer.Writer;
import java.util.List;
import java.util.UUID;

@Writer
public class CryptoAssetRevisionEvidenceWriter {

    private final CryptoAssetRevisionEvidenceRepository revisionEvidence;

    public CryptoAssetRevisionEvidenceWriter(CryptoAssetRevisionEvidenceRepository revisionEvidence) {
        this.revisionEvidence = revisionEvidence;
    }

    public void retain(UUID observed, UUID assessment, List<UUID> assets) {
        revisionEvidence.retain(observed, assessment, assets);
    }

    public void assess(UUID assessment, List<String> completeLocations) {
        revisionEvidence.assess(assessment, completeLocations.toArray(String[]::new), IdentityRuleset.VERSION);
    }

    public void removeForCbom(UUID cbomUuid) {
        revisionEvidence.removeObservations(cbomUuid);
        revisionEvidence.removeAssessment(cbomUuid);
    }
}
