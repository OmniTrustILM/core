package com.otilm.core.cbom.ingest;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.cbom.CbomRevisionEvidenceDto;
import com.otilm.core.cbom.asset.CbomOccurrenceDtoMapper;
import com.otilm.core.dao.entity.Cbom;
import com.otilm.core.dao.entity.UniquelyIdentifiedAndAudited_;
import com.otilm.core.dao.entity.UniquelyIdentified_;
import com.otilm.core.dao.entity.cbom.CryptoAsset;
import com.otilm.core.dao.entity.cbom.CryptoAssetRevisionEvidence;
import com.otilm.core.dao.entity.cbom.CryptoAssetRevisionEvidence_;
import com.otilm.core.dao.repository.CbomRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetRevisionEvidenceRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetRevisionEvidenceRepository.RevisionRow;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.AuthorizationEnforcer;
import com.otilm.core.security.authz.ObjectFilterAspect;
import com.otilm.core.security.authz.SecurityFilter;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import jakarta.persistence.criteria.Subquery;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.apache.commons.lang3.function.TriFunction;
import org.springframework.data.domain.Limit;
import org.springframework.stereotype.Service;

@Service
public class CbomRevisionEvidenceReader {

    private static final int EVIDENCE_LIMIT = 100;
    private static final Limit PROBE_LIMIT = Limit.of(EVIDENCE_LIMIT + 1);

    private final CryptoAssetRevisionEvidenceRepository repository;
    private final CbomRepository cbomRepository;
    private final CryptoAssetRepository assetRepository;
    private final AuthorizationEnforcer authorizationEnforcer;
    private final ObjectFilterAspect objectFilterAspect;

    public CbomRevisionEvidenceReader(CryptoAssetRevisionEvidenceRepository repository, CbomRepository cbomRepository,
            CryptoAssetRepository assetRepository, AuthorizationEnforcer authorizationEnforcer,
            ObjectFilterAspect objectFilterAspect) {
        this.repository = repository;
        this.cbomRepository = cbomRepository;
        this.assetRepository = assetRepository;
        this.authorizationEnforcer = authorizationEnforcer;
        this.objectFilterAspect = objectFilterAspect;
    }

    public record EvidencePage(List<CbomRevisionEvidenceDto> items, boolean truncated) {
        private static final EvidencePage EMPTY = new EvidencePage(List.of(), false);
    }

    public EvidencePage forAsset(UUID asset) {
        if (!repository.existsByAssetUuid(asset)) {
            return EvidencePage.EMPTY;
        }
        Set<UUID> visible = visibleRevisions(asset, true);
        return visible.isEmpty() ? EvidencePage.EMPTY : page(repository.findByAsset(asset, visible, PROBE_LIMIT));
    }

    public EvidencePage forCbom(UUID cbom) {
        if (!repository.existsByObservedCbomUuidOrAssessedCbomUuid(cbom, cbom)
                || !authorizationEnforcer.isAuthorized(Resource.CRYPTO_ASSET, ResourceAction.LIST)) {
            return EvidencePage.EMPTY;
        }
        Set<UUID> visible = visibleRevisions(cbom, false);
        if (visible.isEmpty()) {
            return EvidencePage.EMPTY;
        }
        SecurityFilter assetFilter = SecurityFilter.create();
        objectFilterAspect.populateSecurityFilter(Resource.CRYPTO_ASSET, ResourceAction.LIST, null, null, assetFilter);
        // Only an unrestricted list scope can cover an archived identifier whose live asset no longer exists.
        boolean unrestrictedAssets = assetFilter.allowsEveryObject();
        List<UUID> visibleAssets = unrestrictedAssets
                ? List.of()
                : assetRepository.findUuidsUsingSecurityFilter(assetFilter, referencesAsset(cbom), null, null);
        if (!unrestrictedAssets && visibleAssets.isEmpty()) {
            return EvidencePage.EMPTY;
        }
        return page(repository.findByCbom(cbom, visible, unrestrictedAssets, visibleAssets, PROBE_LIMIT));
    }

    private Set<UUID> visibleRevisions(UUID uuid, boolean assetScope) {
        TriFunction<Root<Cbom>, CriteriaBuilder, CriteriaQuery<?>, Predicate> related = referencesTo(uuid, assetScope);
        SecurityFilter detail = SecurityFilter.create();
        objectFilterAspect.populateSecurityFilter(Resource.CBOM, ResourceAction.DETAIL, null, null, detail);
        Set<UUID> visible = new HashSet<>(cbomRepository.findUuidsUsingSecurityFilter(detail, related, null, null));
        if (assetScope && !visible.isEmpty()) {
            SecurityFilter list = SecurityFilter.create();
            objectFilterAspect.populateSecurityFilter(Resource.CBOM, ResourceAction.LIST, null, null, list);
            if (!list.allowsEveryObject()) {
                visible.retainAll(cbomRepository.findUuidsUsingSecurityFilter(list, related, null, null));
            }
        }
        return visible;
    }

    private static TriFunction<Root<CryptoAsset>, CriteriaBuilder, CriteriaQuery<?>, Predicate> referencesAsset(
            UUID cbom) {
        return (root, cb, query) -> {
            Subquery<Integer> related = query.subquery(Integer.class);
            Root<CryptoAssetRevisionEvidence> evidence = related.from(CryptoAssetRevisionEvidence.class);
            related
                    .select(cb.literal(1))
                    .where(belongsToCbom(cb, evidence, cbom),
                            cb
                                    .equal(evidence.get(CryptoAssetRevisionEvidence_.assetUuid),
                                            root.get(UniquelyIdentifiedAndAudited_.uuid)));
            return cb.exists(related);
        };
    }

    private static Predicate belongsToCbom(CriteriaBuilder cb, Root<CryptoAssetRevisionEvidence> evidence, UUID cbom) {
        return cb
                .or(cb.equal(evidence.get(CryptoAssetRevisionEvidence_.observedCbomUuid), cbom),
                        cb.equal(evidence.get(CryptoAssetRevisionEvidence_.assessedCbomUuid), cbom));
    }

    private static TriFunction<Root<Cbom>, CriteriaBuilder, CriteriaQuery<?>, Predicate> referencesTo(UUID uuid,
            boolean assetScope) {
        return (root, cb, query) -> {
            Subquery<Integer> related = query.subquery(Integer.class);
            Root<CryptoAssetRevisionEvidence> evidence = related.from(CryptoAssetRevisionEvidence.class);
            Predicate scope = assetScope
                    ? cb.equal(evidence.get(CryptoAssetRevisionEvidence_.assetUuid), uuid)
                    : belongsToCbom(cb, evidence, uuid);
            related
                    .select(cb.literal(1))
                    .where(scope,
                            cb
                                    .or(cb
                                            .equal(evidence.get(CryptoAssetRevisionEvidence_.observedCbomUuid),
                                                    root.get(UniquelyIdentified_.uuid)),
                                            cb
                                                    .equal(evidence.get(CryptoAssetRevisionEvidence_.assessedCbomUuid),
                                                            root.get(UniquelyIdentified_.uuid))));
            return cb.exists(related);
        };
    }

    private static EvidencePage page(List<RevisionRow> rows) {
        List<CbomRevisionEvidenceDto> items = rows
                .stream()
                .limit(EVIDENCE_LIMIT)
                .map(CbomRevisionEvidenceReader::toDto)
                .toList();
        return new EvidencePage(items, rows.size() > EVIDENCE_LIMIT);
    }

    private static CbomRevisionEvidenceDto toDto(RevisionRow row) {
        CryptoAssetRevisionEvidence occurrence = row.occurrence();
        return new CbomRevisionEvidenceDto(occurrence.getAssetUuid(), occurrence.getAssetName(),
                occurrence.getObservedCbomUuid(), row.observedVersion(), occurrence.getAssessedCbomUuid(),
                row.assessedVersion(), occurrence.getStatus(),
                CbomOccurrenceDtoMapper.toEvidenceDto(occurrence.getEvidence()));
    }
}
