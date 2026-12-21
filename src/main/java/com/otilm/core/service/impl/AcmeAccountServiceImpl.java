package com.otilm.core.service.impl;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.acme.AcmeAccountListResponseDto;
import com.otilm.api.model.client.acme.AcmeAccountResponseDto;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.core.acme.AccountStatus;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.scheduler.PaginationRequestDto;
import com.otilm.core.dao.entity.acme.AcmeAccount;
import com.otilm.core.dao.entity.acme.AcmeAccount_;
import com.otilm.core.dao.repository.acme.AcmeAccountRepository;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.AuthorizationEnforcer;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.ListingParent;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.AcmeAccountExternalService;
import com.otilm.core.service.AcmeAccountInternalService;
import com.otilm.core.service.writer.AcmeChallengeWriter;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import jakarta.transaction.Transactional;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service(Resource.Codes.ACME_ACCOUNT)
@Transactional
public class AcmeAccountServiceImpl implements AcmeAccountExternalService, AcmeAccountInternalService {

    private static final Logger logger = LoggerFactory.getLogger(AcmeAccountServiceImpl.class);

    private AcmeAccountRepository acmeAccountRepository;
    private AuthorizationEnforcer authorizationEnforcer;
    private AcmeChallengeWriter acmeChallengeWriter;

    @PersistenceContext
    private EntityManager entityManager;

    @Autowired
    public void setAuthorizationEnforcer(AuthorizationEnforcer authorizationEnforcer) {
        this.authorizationEnforcer = authorizationEnforcer;
    }

    @Autowired
    public void setAcmeAccountRepository(AcmeAccountRepository acmeAccountRepository) {
        this.acmeAccountRepository = acmeAccountRepository;
    }

    @Autowired
    public void setAcmeChallengeWriter(AcmeChallengeWriter acmeChallengeWriter) {
        this.acmeChallengeWriter = acmeChallengeWriter;
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_ACCOUNT, action = ResourceAction.REVOKE,
            parentResource = Resource.ACME_PROFILE, parentAction = ResourceAction.DETAIL)
    public void revokeAccount(SecuredParentUUID acmeProfileUuid, SecuredUUID uuid) throws NotFoundException {
        requireUnderAcmeProfile(getAcmeAccountEntity(uuid), acmeProfileUuid, uuid);
        revokeAccount(uuid);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_ACCOUNT, action = ResourceAction.ENABLE,
            parentResource = Resource.ACME_PROFILE, parentAction = ResourceAction.DETAIL)
    public void enableAccount(SecuredParentUUID acmeProfileUuid, SecuredUUID uuid) throws NotFoundException {
        AcmeAccount account = getAcmeAccountEntity(uuid);
        requireUnderAcmeProfile(account, acmeProfileUuid, uuid);
        if (!account.getStatus().equals(AccountStatus.VALID)) {
            throw new ValidationException(ValidationError.create("Cannot enable a revoked account"));
        }
        account.setEnabled(true);
        acmeAccountRepository.save(account);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_ACCOUNT, action = ResourceAction.ENABLE,
            parentResource = Resource.ACME_PROFILE, parentAction = ResourceAction.DETAIL)
    public void disableAccount(SecuredParentUUID acmeProfileUuid, SecuredUUID uuid) throws NotFoundException {
        AcmeAccount account = getAcmeAccountEntity(uuid);
        requireUnderAcmeProfile(account, acmeProfileUuid, uuid);
        if (!account.getStatus().equals(AccountStatus.VALID)) {
            throw new ValidationException(ValidationError.create("Cannot disable a revoked account"));
        }
        account.setEnabled(false);
        acmeAccountRepository.save(account);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_ACCOUNT, action = ResourceAction.ENABLE)
    public void bulkEnableAccount(List<SecuredUUID> uuids) {
        for (SecuredUUID uuid : inLockOrder(uuids)) {
            try {
                AcmeAccount acmeAccount = getAcmeAccountEntity(uuid);
                if (!acmeAccount.getStatus().equals(AccountStatus.VALID)) {
                    logger.warn("Incorrect ACME Account status. Cannot enable");
                }
                if (acmeAccount.isEnabled()) {
                    logger.warn("ACME Account is already enabled");
                }
                acmeAccount.setEnabled(true);
                acmeAccountRepository.save(acmeAccount);
            } catch (NotFoundException e) {
                logger.warn(e.getMessage());
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_ACCOUNT, action = ResourceAction.ENABLE)
    public void bulkDisableAccount(List<SecuredUUID> uuids) {
        for (SecuredUUID uuid : inLockOrder(uuids)) {
            try {
                AcmeAccount acmeAccount = getAcmeAccountEntity(uuid);
                if (!acmeAccount.isEnabled()) {
                    logger.warn("ACME Account is already disabled");
                }
                acmeAccount.setEnabled(false);
                acmeAccountRepository.save(acmeAccount);
            } catch (NotFoundException e) {
                logger.warn(e.getMessage());
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_ACCOUNT, action = ResourceAction.REVOKE)
    public void bulkRevokeAccount(List<SecuredUUID> uuids) {
        for (SecuredUUID uuid : inLockOrder(uuids)) {
            try {
                revokeAccount(uuid);
            } catch (NotFoundException e) {
                logger.warn(e.getMessage());
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_ACCOUNT, action = ResourceAction.LIST,
            parentResource = Resource.ACME_PROFILE, parentAction = ResourceAction.LIST)
    public List<AcmeAccountListResponseDto> listAcmeAccounts(SecurityFilter filter) {
        filter.setParentRefProperty("acmeProfileUuid");
        return acmeAccountRepository
                .findUsingSecurityFilter(filter)
                .stream()
                .map(AcmeAccount::mapToDtoForUiSimple)
                .collect(Collectors.toList());
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_ACCOUNT, action = ResourceAction.DETAIL,
            parentResource = Resource.ACME_PROFILE, parentAction = ResourceAction.DETAIL)
    public AcmeAccountResponseDto getAcmeAccount(SecuredParentUUID acmeProfileUuid, SecuredUUID uuid)
            throws NotFoundException {
        AcmeAccount acmeAccount = getAcmeAccountEntity(uuid);
        requireUnderAcmeProfile(acmeAccount, acmeProfileUuid, uuid);

        // Counted in the database, so that viewing the account does not write it and conflict with a concurrent
        // change; the refresh brings the new count into the copy read above.
        int invalidatedExpiredOrders = acmeChallengeWriter.invalidateExpiredOrders(acmeAccount.getUuid());
        if (invalidatedExpiredOrders > 0) {
            acmeChallengeWriter.countFailedOrders(acmeAccount.getUuid(), invalidatedExpiredOrders);
            entityManager.refresh(acmeAccount);
        }

        return acmeAccount.mapToDtoForUi();
    }

    /**
     * Each account is written before the next is read, so a bulk change locks the accounts one by one in this order:
     * the UUID order a deletion of RA Profiles or ACME Profiles locks the accounts it deletes in. The canonical text of
     * a UUID sorts as PostgreSQL sorts the uuid type.
     */
    private static List<SecuredUUID> inLockOrder(List<SecuredUUID> uuids) {
        return uuids.stream().sorted(Comparator.comparing(uuid -> uuid.getValue().toString())).toList();
    }

    private AcmeAccount getAcmeAccountEntity(SecuredUUID uuid) throws NotFoundException {
        return acmeAccountRepository.findByUuid(uuid).orElseThrow(() -> new NotFoundException(AcmeAccount.class, uuid));
    }

    /**
     * The caller was authorized on the ACME profile the URL names, so an account under another ACME profile is not
     * found there, in the words used for one that does not exist.
     */
    private static void requireUnderAcmeProfile(AcmeAccount account, SecuredParentUUID acmeProfileUuid,
            SecuredUUID uuid) throws NotFoundException {
        if (!acmeProfileUuid.getValue().equals(account.getAcmeProfileUuid())) {
            logger.debug("ACME account {} is not under ACME profile {}", account.getUuid(), acmeProfileUuid);
            throw new NotFoundException(AcmeAccount.class, uuid);
        }
    }

    public void revokeAccount(SecuredUUID uuid) throws NotFoundException {
        AcmeAccount account = getAcmeAccountEntity(uuid);
        if (account.getStatus().equals(AccountStatus.REVOKED)) {
            throw new ValidationException(ValidationError.create("Cannot revoke a revoked account"));
        }
        account.setStatus(AccountStatus.REVOKED);
        account.setEnabled(false);
        acmeAccountRepository.save(account);
    }

    @Override
    public Optional<ListingParent> listingParent() {
        return Optional.of(new ListingParent(Resource.ACME_PROFILE, ResourceAction.LIST, "acmeProfileUuid"));
    }

    @Override
    public NameAndUuidDto getResourceObjectInternal(UUID objectUuid) throws NotFoundException {
        return acmeAccountRepository.findResourceObject(objectUuid, AcmeAccount_.accountId);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_ACCOUNT, action = ResourceAction.DETAIL)
    public NameAndUuidDto getResourceObjectExternal(SecuredUUID objectUuid) throws NotFoundException {
        AcmeAccount account = getAcmeAccountEntity(objectUuid);
        authorizationEnforcer
                .enforce(Resource.ACME_PROFILE, ResourceAction.DETAIL, account.getAcmeProfile().getSecuredUuid());
        return new NameAndUuidDto(account.getUuid(), account.getAccountId());
    }

    @Override
    public List<NameAndUuidDto> listResourceObjects(SecurityFilter filter, List<SearchFilterRequestDto> filters,
            PaginationRequestDto pagination) {
        return acmeAccountRepository.listResourceObjects(filter, AcmeAccount_.accountId);
    }

    @Override
    public void evaluatePermissionChain(SecuredUUID uuid) throws NotFoundException {
        // Permission evaluation logic not required
    }
}
