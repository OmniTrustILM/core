package com.otilm.core.service.store;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.Approval;
import com.otilm.core.dao.entity.ApprovalProfile;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.ComplianceProfile;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.Discovery;
import com.otilm.core.dao.entity.EntityInstanceReference;
import com.otilm.core.dao.entity.Location;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.Secret;
import com.otilm.core.dao.entity.TokenInstanceReference;
import com.otilm.core.dao.entity.TokenProfile;
import com.otilm.core.dao.entity.UniquelyIdentifiedObject;
import com.otilm.core.dao.entity.VaultInstance;
import com.otilm.core.dao.entity.VaultProfile;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.entity.cmp.CmpProfile;
import com.otilm.core.dao.entity.est.EstProfile;
import com.otilm.core.dao.entity.notifications.NotificationProfile;
import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.dao.entity.signing.SigningProfile;
import com.otilm.core.dao.entity.signing.TspProfile;
import com.otilm.core.dao.repository.CertificateRepository;
import jakarta.persistence.EntityManager;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Root;
import java.util.Map;
import java.util.UUID;

/**
 * Looks up objects that Core keeps in its own database. A writer calls the store while holding the lock the writer
 * shares with the object's purge, so an object deleted meanwhile is seen as missing.
 */
@Store
public class ObjectExistenceStore {

    /** The entities holding the objects that comments and compliance-profile associations attach to. */
    private static final Map<Resource, Class<? extends UniquelyIdentifiedObject>> HOST_ENTITIES = Map
            .ofEntries(Map.entry(Resource.CONNECTOR, Connector.class),
                    Map.entry(Resource.ACME_PROFILE, AcmeProfile.class),
                    Map.entry(Resource.SCEP_PROFILE, ScepProfile.class),
                    Map.entry(Resource.CMP_PROFILE, CmpProfile.class),
                    Map.entry(Resource.EST_PROFILE, EstProfile.class),
                    Map.entry(Resource.AUTHORITY, AuthorityInstanceReference.class),
                    Map.entry(Resource.RA_PROFILE, RaProfile.class), Map.entry(Resource.CERTIFICATE, Certificate.class),
                    Map.entry(Resource.COMPLIANCE_PROFILE, ComplianceProfile.class),
                    Map.entry(Resource.DISCOVERY, Discovery.class),
                    Map.entry(Resource.ENTITY, EntityInstanceReference.class),
                    Map.entry(Resource.LOCATION, Location.class), Map.entry(Resource.TOKEN_PROFILE, TokenProfile.class),
                    Map.entry(Resource.TOKEN, TokenInstanceReference.class),
                    Map.entry(Resource.CRYPTOGRAPHIC_KEY, CryptographicKey.class),
                    Map.entry(Resource.APPROVAL_PROFILE, ApprovalProfile.class),
                    Map.entry(Resource.APPROVAL, Approval.class),
                    Map.entry(Resource.NOTIFICATION_PROFILE, NotificationProfile.class),
                    Map.entry(Resource.CRYPTOGRAPHIC_KEY_ITEM, CryptographicKeyItem.class),
                    Map.entry(Resource.VAULT, VaultInstance.class),
                    Map.entry(Resource.VAULT_PROFILE, VaultProfile.class), Map.entry(Resource.SECRET, Secret.class),
                    Map.entry(Resource.SIGNING_PROFILE, SigningProfile.class),
                    Map.entry(Resource.TSP_PROFILE, TspProfile.class));

    private final EntityManager entityManager;
    private final CertificateRepository certificateRepository;

    public ObjectExistenceStore(EntityManager entityManager, CertificateRepository certificateRepository) {
        this.entityManager = entityManager;
        this.certificateRepository = certificateRepository;
    }

    /** Writers report a missing object through this method, so each of them throws the same error. */
    public void requireExisting(Resource resource, UUID objectUuid) throws NotFoundException {
        if (!exists(resource, objectUuid)) {
            throw new NotFoundException(resource.getLabel(), objectUuid);
        }
    }

    /**
     * A certificate request counts as existing only while a certificate refers to it, because the request is deleted
     * with its last certificate.
     *
     * @throws IllegalArgumentException for a resource that hosts neither comments nor compliance-profile associations
     */
    public boolean exists(Resource resource, UUID objectUuid) {
        if (resource == Resource.CERTIFICATE_REQUEST) {
            return isReferencedByCertificate(objectUuid);
        }
        Class<? extends UniquelyIdentifiedObject> entityClass = hostEntityOf(resource);
        CriteriaBuilder criteriaBuilder = entityManager.getCriteriaBuilder();
        CriteriaQuery<Long> countQuery = criteriaBuilder.createQuery(Long.class);
        Root<?> object = countQuery.from(entityClass);
        countQuery.select(criteriaBuilder.count(object)).where(criteriaBuilder.equal(object.get("uuid"), objectUuid));
        return entityManager.createQuery(countQuery).getSingleResult() > 0;
    }

    private boolean isReferencedByCertificate(UUID certificateRequestUuid) {
        return certificateRequestUuid != null
                && certificateRepository.existsByCertificateRequestUuid(certificateRequestUuid);
    }

    private static Class<? extends UniquelyIdentifiedObject> hostEntityOf(Resource resource) {
        Class<? extends UniquelyIdentifiedObject> entityClass = HOST_ENTITIES.get(resource);
        if (entityClass == null) {
            throw new IllegalArgumentException("Objects of resource " + resource + " host no comments or associations");
        }
        return entityClass;
    }
}
