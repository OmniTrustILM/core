package com.otilm.core.service.v2.impl;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.client.certificate.SearchRequestDto;
import com.otilm.api.model.client.certificate.SearchSortRequestDto;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePurpose;
import com.otilm.api.model.client.trustedcertificate.v2.PlatformBundleCertificateDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateAddRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateApplyRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateBulkItemDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateBulkResultDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateListDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificatePlatformDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateRemoveRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateSyncDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateUpdateRequestDto;
import com.otilm.api.model.common.PaginationResponseDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateTrustDto;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.api.model.core.search.SearchFieldDataDto;
import com.otilm.api.model.core.search.SortDirection;
import com.otilm.api.model.core.settings.CertificateValidationSettingsDto;
import com.otilm.core.aop.OutsideTransaction;
import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry.DetectedCertificate;
import com.otilm.core.certificate.type.X509CertificateTypeHandler;
import com.otilm.core.comparator.SearchFieldDataComparator;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.dao.entity.TrustedCertificateSync;
import com.otilm.core.dao.entity.UniquelyIdentified_;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.SortSpecification;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.dao.repository.TrustedCertificateSyncRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.mapper.workflows.PaginationResponseMapper;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.trust.PlatformWaitingRow;
import com.otilm.core.provisioning.ProvisioningException;
import com.otilm.core.security.authz.AuthorizationEnforcer;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.CertificateUploadService;
import com.otilm.core.service.TrustedCertificateInternalService;
import com.otilm.core.service.trust.DeploymentBundlePlatformTrust;
import com.otilm.core.service.trust.PlatformApplyResult;
import com.otilm.core.service.trust.PlatformRecord;
import com.otilm.core.service.trust.PlatformTrustManager;
import com.otilm.core.service.trust.PlatformTrustNotManagedException;
import com.otilm.core.service.trust.ProvisioningPlatformTrust;
import com.otilm.core.service.trust.TrustCandidateValidator;
import com.otilm.core.service.v2.TrustedCertificateExternalService;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import com.otilm.core.service.writer.TrustedCertificateWriter.PendingRemoval;
import com.otilm.core.util.FilterPredicatesBuilder;
import com.otilm.core.util.RequestValidatorHelper;
import com.otilm.core.util.SearchHelper;
import com.otilm.core.util.SortOrderBuilder;
import com.otilm.core.validation.certificate.CertificateExpiry;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Order;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.BiFunction;
import java.util.stream.Stream;
import lombok.RequiredArgsConstructor;
import org.apache.commons.lang3.function.TriFunction;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.BERTags;
import org.bouncycastle.jcajce.provider.asymmetric.x509.CertificateFactory;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.util.encoders.DecoderException;
import org.bouncycastle.util.io.pem.PemObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;

/**
 * The trust table holds the intent; the platform learns it through the {@link PlatformTrustManager}.
 *
 * <p>
 * Methods that call the platform run outside a transaction, and each local write goes through
 * {@link TrustedCertificateWriter} in a short transaction of its own. A failed platform call undoes no write: the row
 * keeps the intent and shows the observed state, and Re-apply retries.
 */
@Service(Resource.Codes.TRUSTED_CERTIFICATE)
@RequiredArgsConstructor
public class TrustedCertificateServiceImpl
        implements
            TrustedCertificateExternalService,
            TrustedCertificateInternalService {

    private static final Logger logger = LoggerFactory.getLogger(TrustedCertificateServiceImpl.class);

    private static final String CERTIFICATE_NOT_FOUND = "Certificate not found";
    private static final String TRUSTED_CERTIFICATE_NOT_FOUND = "Trusted certificate not found";
    private static final String NOT_PLATFORM_TRUSTED = "Trusted certificate is not trusted for the platform";
    private static final String NOT_ONE_CERTIFICATE = "Certificate content is not a single X.509 certificate";
    private static final String PLATFORM_REFUSED = "The platform refused the certificate";
    private static final String DEPLOYMENT_FAILED = "The platform deployment failed";
    private static final String REMOVAL_FAILED = "The platform removal failed";
    private static final String NOT_APPLIED = "The platform did not apply the change";
    private static final String NO_CONTENT = "Certificate has no content";
    private static final String NOT_CHANGED = "The trusted certificate could not be changed";
    private static final String REMOVED_WHILE_STORED = "Platform trust was removed while the platform stored the "
            + "certificate";
    private static final String WITHDRAWAL_FAILED = REMOVED_WHILE_STORED
            + ", which the platform still holds until Re-apply removes it";
    private static final int DEFAULT_EXPIRING_THRESHOLD_DAYS = 30;
    /** The repository's fallback order, which the list never reaches: every list request carries a sort. */
    private static final BiFunction<Root<TrustedCertificate>, CriteriaBuilder, Order> BY_ROW_UUID = (root, cb) -> cb
            .asc(root.get(UniquelyIdentified_.uuid.getName()));
    private static final Set<TrustedCertificatePlatformState> TRANSITIONAL_STATES = EnumSet
            .of(TrustedCertificatePlatformState.PENDING, TrustedCertificatePlatformState.APPLYING,
                    TrustedCertificatePlatformState.REMOVING);
    private static final Set<TrustedCertificatePlatformState> REMOVAL_STATES = EnumSet
            .of(TrustedCertificatePlatformState.REMOVING, TrustedCertificatePlatformState.REMOVAL_FAILED);
    private static final Set<TrustedCertificatePlatformState> REAPPLY_STATES = EnumSet
            .of(TrustedCertificatePlatformState.PENDING, TrustedCertificatePlatformState.FAILED,
                    TrustedCertificatePlatformState.MISSING, TrustedCertificatePlatformState.REMOVAL_FAILED);

    private final TrustedCertificateRepository trustedCertificateRepository;
    private final TrustedCertificateSyncRepository trustedCertificateSyncRepository;
    private final CertificateRepository certificateRepository;
    private final CertificateContentRepository certificateContentRepository;
    private final TrustedCertificateWriter writer;
    private final PlatformTrustManager platformTrustManager;
    private final AuthorizationEnforcer authorizationEnforcer;
    private final CertificateTypeHandlerRegistry certificateTypeHandlerRegistry;
    private final CertificateUploadService certificateUploadService;

    @Override
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.LIST)
    public List<SearchFieldDataByGroupDto> getSearchableFieldInformation() {
        List<SearchFieldDataDto> fields = new ArrayList<>(
                ListFields.SEARCHABLE.stream().map(TrustedCertificateServiceImpl::searchFieldOf).toList());
        fields.sort(new SearchFieldDataComparator());
        return List.of(new SearchFieldDataByGroupDto(fields, FilterFieldSource.PROPERTY));
    }

    /**
     * Lists archived trusted certificates too, since the expiry warning is the only expiry signal an archived trust
     * anchor gets. Rows in a transitional state are refreshed from the platform first, whichever page they fall on.
     */
    @Override
    @OutsideTransaction
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.LIST)
    public PaginationResponseDto<TrustedCertificateListDto> listTrustedCertificates(SearchRequestDto request,
            SecurityFilter filter) {
        RequestValidatorHelper.revalidateSearchRequestDto(request);
        requirePropertyFilters(request.getFilters());
        SortSpecification sort = sortOf(request.getSort());
        boolean managed = platformTrustManager.isManaged();
        if (managed) {
            refreshTransitionalRows();
        }
        TriFunction<Root<TrustedCertificate>, CriteriaBuilder, CriteriaQuery<?>, Predicate> where = (root, cb,
                query) -> FilterPredicatesBuilder.getFiltersPredicate(cb, query, root, request.getFilters(), null);
        Pageable page = PageRequest.of(request.getPageNumber() - 1, request.getItemsPerPage());
        List<UUID> pageUuids = trustedCertificateRepository
                .findUuidsUsingSecurityFilter(filter, where, page, BY_ROW_UUID, sort);
        List<TrustedCertificate> rows = SortOrderBuilder
                .rankBy(pageUuids, trustedCertificateRepository.findAllWithCertificateByUuidIn(pageUuids),
                        TrustedCertificate::getUuid);
        long totalItems = trustedCertificateRepository.countUsingSecurityFilter(filter, where);
        ExpiryRule expiry = ExpiryRule.current();
        List<TrustedCertificateListDto> items = rows.stream().map(row -> toListDto(row, managed, expiry)).toList();
        return PaginationResponseMapper.toDto(items, request.getPageNumber(), request.getItemsPerPage(), totalItems);
    }

    @Override
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.DETAIL)
    public TrustedCertificateDto getTrustedCertificate(SecuredUUID uuid) throws NotFoundException {
        TrustedCertificate row = trustedCertificateRepository
                .findWithCertificateByUuid(uuid.getValue())
                .orElseThrow(() -> new NotFoundException("Trusted certificate", uuid.toString()));
        return toDto(row, platformTrustManager.isManaged(), ExpiryRule.current());
    }

    /**
     * Trusts inventory certificates, or one uploaded certificate, for the requested purposes. Each certificate is
     * checked and recorded on its own; the platform is then told about the ones with the platform purpose and applies
     * them in one deployment. A certificate whose platform removal is still pending is restored rather than added
     * again.
     */
    @Override
    @OutsideTransaction
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.CREATE)
    public TrustedCertificateBulkResultDto addTrustedCertificates(TrustedCertificateAddRequestDto request) {
        Purposes requested = Purposes.of(request.getPurposes());
        boolean byUuids = request.getCertificateUuids() != null && !request.getCertificateUuids().isEmpty();
        boolean byContent = request.getCertificateContent() != null;
        if (byUuids == byContent) {
            throw new ValidationException("Exactly one of certificateUuids and certificateContent must be set");
        }
        if (requested.platform() && !platformTrustManager.isManaged()) {
            throw new PlatformTrustNotManagedException(DeploymentBundlePlatformTrust.NOT_MANAGED_MESSAGE);
        }

        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
        List<BulkItem> items = byContent
                ? List.of(resolveContent(request.getCertificateContent().content(), requested, now))
                : resolveUuids(request.getCertificateUuids(), requested, now);
        items.stream().filter(BulkItem::isAccepted).forEach(item -> perItem(item, () -> recordIntent(item, requested)));
        if (requested.platform()) {
            PlatformBatch batch = new PlatformBatch(now);
            items.stream().filter(BulkItem::isAccepted).forEach(item -> perItem(item, () -> batch.store(item)));
            batch.apply();
        }
        return toBulkResult(items);
    }

    /**
     * Replaces the purposes of trusted certificates. An added purpose is checked against the trust rules; a dropped
     * platform purpose is removed from the platform, and the row waits for the platform to confirm it.
     */
    @Override
    @OutsideTransaction
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.UPDATE)
    public TrustedCertificateBulkResultDto updateTrustedCertificates(TrustedCertificateUpdateRequestDto request) {
        Purposes requested = Purposes.of(request.getPurposes());
        List<String> uuids = requireUuids(request.getUuids());
        boolean managed = platformTrustManager.isManaged();
        if (requested.platform() && !managed) {
            throw new PlatformTrustNotManagedException(DeploymentBundlePlatformTrust.NOT_MANAGED_MESSAGE);
        }

        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
        List<BulkItem> items = resolveRows(uuids);
        PlatformBatch batch = new PlatformBatch(now);
        items
                .stream()
                .filter(BulkItem::isAccepted)
                .forEach(item -> perItem(item, () -> changePurposes(item, requested, managed, batch, now)));
        batch.apply();
        return toBulkResult(items);
    }

    /**
     * Removes all trust from trusted certificates; the certificates stay in the inventory. A certificate the platform
     * holds keeps its row, with the removal pending, until the platform confirms it.
     */
    @Override
    @OutsideTransaction
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.DELETE)
    public TrustedCertificateBulkResultDto removeTrustedCertificates(TrustedCertificateRemoveRequestDto request) {
        List<String> uuids = requireUuids(request.getUuids());
        boolean managed = platformTrustManager.isManaged();

        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
        List<BulkItem> items = resolveRows(uuids);
        PlatformBatch batch = new PlatformBatch(now);
        items
                .stream()
                .filter(BulkItem::isAccepted)
                .forEach(item -> perItem(item, () -> removeTrust(item, managed, batch)));
        batch.apply();
        return toBulkResult(items);
    }

    /**
     * Sends the platform what it lacks and applies once: a certificate it does not hold is stored again, a failed
     * removal is requested again, and a certificate whose removal is pending is never stored again.
     */
    @Override
    @OutsideTransaction
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.UPDATE)
    public TrustedCertificateBulkResultDto applyTrustedCertificates(TrustedCertificateApplyRequestDto request) {
        if (!platformTrustManager.isManaged()) {
            throw new PlatformTrustNotManagedException(DeploymentBundlePlatformTrust.NOT_MANAGED_MESSAGE);
        }
        List<String> uuids = request == null ? null : request.getUuids();

        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
        List<BulkItem> items = uuids == null ? rowsToReapply() : resolveRows(requireUuids(uuids));
        PlatformBatch batch = new PlatformBatch(now);
        items.stream().filter(BulkItem::isAccepted).forEach(item -> perItem(item, () -> reapply(item, batch, now)));
        batch.apply();
        items
                .stream()
                .filter(BulkItem::isAccepted)
                .filter(item -> item.message != null)
                .forEach(item -> item.refuse(item.message));
        return toBulkResult(items);
    }

    @Override
    public Optional<CertificateTrustDto> trustOf(UUID certificateUuid) {
        boolean managed = platformTrustManager.isManaged();
        return trustedCertificateRepository.findByCertificateUuid(certificateUuid).map(row -> toTrustDto(row, managed));
    }

    @Override
    @OutsideTransaction
    @ExternalAuthorization(resource = Resource.TRUSTED_CERTIFICATE, action = ResourceAction.LIST)
    public TrustedCertificatePlatformDto getPlatformTrust() {
        ExpiryRule expiry = ExpiryRule.current();
        List<PlatformBundleCertificateDto> bundle = platformTrustManager.bundle();
        // a bundle entry is no inventory certificate, so it belongs to no RA profile
        bundle
                .forEach(certificate -> certificate
                        .setExpiring(expiry.isExpiring(certificate.getNotAfter().toInstant(), null)));

        TrustedCertificatePlatformDto dto = new TrustedCertificatePlatformDto();
        dto.setManaged(platformTrustManager.isManaged());
        dto.setSource(platformTrustManager.source());
        dto.setCertificates(bundle);
        if (dto.isManaged()) {
            dto.setSync(toSyncDto(trustedCertificateSyncRepository.findById(TrustedCertificateSync.SINGLETON_UUID)));
        }
        return dto;
    }

    // ── Add ─────────────────────────────────────────────────────────────────────

    private List<BulkItem> resolveUuids(List<String> certificateUuids, Purposes requested, OffsetDateTime now) {
        List<BulkItem> items = new ArrayList<>();
        for (String reference : distinctReferences(certificateUuids)) {
            BulkItem item = new BulkItem(reference);
            Optional<Certificate> certificate = parseUuid(reference).flatMap(certificateRepository::findByUuid);
            if (certificate.isPresent()) {
                perItem(item, () -> prepare(item, certificate.get(), requested, now));
            } else {
                item.refuse(CERTIFICATE_NOT_FOUND);
            }
            items.add(item);
        }
        return items;
    }

    /**
     * Resolves uploaded content to an inventory certificate. The content is checked before it is uploaded, so a refused
     * certificate leaves nothing in the inventory; one already in the inventory is linked rather than uploaded again.
     */
    private BulkItem resolveContent(byte[] content, Purposes requested, OffsetDateTime now) {
        // the internal upload checks no permission of its own
        authorizationEnforcer.enforce(Resource.CERTIFICATE, ResourceAction.CREATE);
        DetectedCertificate detected = detectOneCertificate(content);
        String fingerprint = detected.certificate().properties().fingerprint();
        BulkItem item = new BulkItem(fingerprint);

        Optional<Certificate> inInventory = certificateRepository.findByFingerprint(fingerprint);
        if (inInventory.isPresent()) {
            perItem(item, () -> prepare(item, inInventory.get(), requested, now));
            return item;
        }
        CertificateTypeHandler handler = detected.handler();
        Certificate candidate = handler.stampIssued(handler.newCertificate(), detected.certificate());
        Optional<String> refusal = TrustCandidateValidator.check(candidate, false, now);
        if (refusal.isPresent()) {
            item.refuse(refusal.get());
            return item;
        }
        try {
            certificateUploadService.upload(Base64.getEncoder().encodeToString(content), null, true);
        } catch (AlreadyExistException e) {
            logger.debug("Certificate {} was uploaded concurrently; linking it", fingerprint);
        } catch (CertificateException e) {
            item.refuse(e.getMessage());
            return item;
        }
        Certificate uploaded = certificateRepository
                .findByFingerprint(fingerprint)
                .orElseThrow(() -> new IllegalStateException("Uploaded certificate " + fingerprint + " not found"));
        perItem(item, () -> prepare(item, uploaded, requested, now));
        return item;
    }

    private DetectedCertificate detectOneCertificate(byte[] content) {
        if (holdsMoreThanOneCertificate(content)) {
            throw new ValidationException(NOT_ONE_CERTIFICATE);
        }
        DetectedCertificate detected = certificateTypeHandlerRegistry
                .detectCertificate(content)
                .filter(found -> found.handler().storesCertificates())
                .orElseThrow(() -> new ValidationException(NOT_ONE_CERTIFICATE));
        if (X509CertificateEntity.fromOrNull(detected.handler().newCertificate()) == null) {
            throw new ValidationException(NOT_ONE_CERTIFICATE);
        }
        return detected;
    }

    /**
     * Whether the content holds more than one certificate: PEM certificates one after another, or a PKCS#7 bundle.
     * Detection reads only the first, as the upload always has, so a chain file would trust its first certificate.
     */
    private static boolean holdsMoreThanOneCertificate(byte[] content) {
        if (!X509CertificateTypeHandler.readsAsPem(content)) {
            return encodedCertificateCount(content) > 1;
        }
        int count = 0;
        try (PEMParser pemParser = new PEMParser(new StringReader(new String(content, StandardCharsets.UTF_8)))) {
            for (PemObject pemObject = pemParser.readPemObject(); pemObject != null; pemObject = pemParser
                    .readPemObject()) {
                count += switch (pemObject.getType()) {
                    case PEMParser.TYPE_CERTIFICATE, PEMParser.TYPE_X509_CERTIFICATE -> 1;
                    case PEMParser.TYPE_PKCS7 -> encodedCertificateCount(pemObject.getContent());
                    default -> 0;
                };
            }
        } catch (IOException | DecoderException e) {
            // a corrupt block, or a last block cut off before its END line, is not one certificate either
            throw new ValidationException(NOT_ONE_CERTIFICATE);
        }
        return count > 1;
    }

    /**
     * Counts with the parser the inventory reads the certificate with, so both agree on what the content holds. That
     * parser stops at the end of a PKCS#7 bundle, so each DER structure in the content is counted on its own, up to the
     * first byte that starts none, such as a trailing line break or padding, which that parser reads past too.
     */
    private static int encodedCertificateCount(byte[] encoded) {
        ByteArrayInputStream remaining = new ByteArrayInputStream(encoded);
        int count = 0;
        try (ASN1InputStream structures = new ASN1InputStream(remaining)) {
            while (startsADerSequence(remaining)) {
                ASN1Primitive structure = structures.readObject();
                count += new CertificateFactory()
                        .engineGenerateCertificates(new ByteArrayInputStream(structure.getEncoded()))
                        .size();
            }
        } catch (IOException | CertificateException e) {
            // a bundle cut off or damaged after its first certificate is not one certificate either
            throw new ValidationException(NOT_ONE_CERTIFICATE);
        }
        return count;
    }

    private static boolean startsADerSequence(ByteArrayInputStream remaining) {
        remaining.mark(1);
        int next = remaining.read();
        remaining.reset();
        return next == (BERTags.CONSTRUCTED | BERTags.SEQUENCE);
    }

    /**
     * Checks an inventory certificate against the trust rules and keeps what the later steps need. A row whose platform
     * removal is pending is restored, and counts as trusted only where the request adds nothing to it.
     */
    private void prepare(BulkItem item, Certificate certificate, Purposes requested, OffsetDateTime now) {
        Optional<TrustedCertificate> row = trustedCertificateRepository.findByCertificateUuid(certificate.getUuid());
        boolean restore = row.isPresent() && row.get().isPlatformRemovalPending();
        boolean alreadyTrusted = row.isPresent() && (!restore || !requested.platform() && row.get().isValidation());
        Optional<String> refusal = TrustCandidateValidator.check(certificate, alreadyTrusted, now);
        if (refusal.isPresent()) {
            item.refuse(refusal.get());
            return;
        }
        item.certificate = X509CertificateEntity.from(certificate);
        item.row = restore ? row.get() : null;
        item.pem = requested.platform() ? pemOf(item.certificate) : null;
    }

    private void recordIntent(BulkItem item, Purposes requested) {
        try {
            if (item.row == null) {
                TrustedCertificatePlatformState state = requested.platform()
                        ? TrustedCertificatePlatformState.PENDING
                        : null;
                item.trustUuid = writer
                        .insert(item.certificate, requested.validation(), requested.platform(), state)
                        .getUuid();
                return;
            }
            TrustedCertificate row = item.row;
            writer.setPurposes(row.getUuid(), row.isValidation() || requested.validation(), requested.platform());
            item.trustUuid = row.getUuid();
        } catch (DataIntegrityViolationException e) {
            logger.debug("Certificate {} was trusted concurrently", item.certificate.getUuid());
            item.refuse(TrustCandidateValidator.ALREADY_TRUSTED);
        }
    }

    // ── Update, remove, re-apply ──────────────────────────────────────────────────

    private List<BulkItem> resolveRows(List<String> uuids) {
        List<BulkItem> items = new ArrayList<>();
        for (String reference : distinctReferences(uuids)) {
            BulkItem item = new BulkItem(reference);
            Optional<TrustedCertificate> row = parseUuid(reference)
                    .flatMap(trustedCertificateRepository::findWithCertificateByUuid);
            if (row.isPresent()) {
                item.row = row.get();
                item.trustUuid = row.get().getUuid();
            } else {
                item.refuse(TRUSTED_CERTIFICATE_NOT_FOUND);
            }
            items.add(item);
        }
        return items;
    }

    private void changePurposes(BulkItem item, Purposes requested, boolean managed, PlatformBatch batch,
            OffsetDateTime now) {
        TrustedCertificate row = item.row;
        boolean addsValidation = requested.validation() && !row.isValidation();
        boolean addsPlatform = requested.platform() && !row.isPlatform();
        boolean dropsPlatform = !requested.platform() && row.isPlatform();
        if (addsValidation || addsPlatform) {
            Optional<String> refusal = TrustCandidateValidator.check(row.getCertificate(), false, now);
            if (refusal.isPresent()) {
                item.refuse(refusal.get());
                return;
            }
        }
        if (requested.validation() == row.isValidation() && !addsPlatform && !dropsPlatform) {
            return;
        }
        item.pem = addsPlatform ? pemOf(row.getCertificate()) : null;
        Optional<PendingRemoval> started = writer
                .setPurposes(row.getUuid(), requested.validation(), requested.platform());
        if (addsPlatform) {
            batch.store(item);
        } else {
            started.ifPresent(removal -> dropFromPlatform(item, removal, managed, batch));
        }
    }

    /**
     * Asks the platform to remove a certificate whose platform purpose was dropped, by the platform uuid the locked row
     * held. Where ILM no longer manages platform trust, or the platform holds nothing for it, the removal ends at once.
     */
    private void dropFromPlatform(BulkItem item, PendingRemoval removal, boolean managed, PlatformBatch batch) {
        if (!managed) {
            writer.clearRemovalPending(item.row.getUuid());
            return;
        }
        Optional<String> platformUuid = batch.platformUuidOf(item, removal.platformUuid());
        if (platformUuid.isPresent()) {
            batch.remove(item, platformUuid.get());
        } else if (item.message == null) {
            writer.clearRemovalPending(item.row.getUuid());
        }
    }

    /**
     * Removes all trust from a row. A row the platform holds stays, with the removal pending, until the platform
     * confirms it; any other row is deleted at once. A removal already pending sends its delete again, since an earlier
     * Remove may have stopped before its delete went out and the platform answers a repeated delete as done.
     */
    private void removeTrust(BulkItem item, boolean managed, PlatformBatch batch) {
        Optional<PendingRemoval> pending = writer.removeAllTrust(item.row.getUuid(), managed);
        if (pending.isEmpty()) {
            item.trustUuid = null;
            return;
        }
        Optional<String> platformUuid = batch.platformUuidOf(item, pending.get().platformUuid());
        if (platformUuid.isPresent()) {
            batch.remove(item, platformUuid.get());
        } else if (item.message == null) {
            // an Add that restored the row while the platform was read keeps it
            settleRemoval(item, item.row.getUuid());
        }
    }

    /** Ends a removal the platform no longer holds; the item names its row only while the row is still there. */
    private void settleRemoval(BulkItem item, UUID trustUuid) {
        writer.settleConfirmedRemoval(trustUuid);
        if (!trustedCertificateRepository.existsById(trustUuid)) {
            item.trustUuid = null;
        }
    }

    private List<BulkItem> rowsToReapply() {
        return trustedCertificateRepository
                .findAllWithCertificateByPlatformStateIn(REAPPLY_STATES)
                .stream()
                .filter(row -> row.isPlatform() || row.isPlatformRemovalPending()
                        && row.getPlatformState() == TrustedCertificatePlatformState.REMOVAL_FAILED)
                .map(BulkItem::of)
                .toList();
    }

    private void reapply(BulkItem item, PlatformBatch batch, OffsetDateTime now) {
        TrustedCertificate row = item.row;
        if (row.isPlatform()) {
            boolean notOnPlatform = row.getPlatformUuid() == null
                    || row.getPlatformState() == TrustedCertificatePlatformState.MISSING;
            if (notOnPlatform) {
                item.pem = pemOf(row.getCertificate());
                writer.recordObserved(row.getUuid(), TrustedCertificatePlatformState.PENDING, null, now);
                batch.store(item);
            } else {
                batch.include(item);
            }
        } else if (row.isPlatformRemovalPending()) {
            // A removal is never stored again; its delete is idempotent, so it is sent again in case it never arrived.
            Optional<String> platformUuid = batch.platformUuidOf(item);
            if (platformUuid.isPresent()) {
                batch.remove(item, platformUuid.get());
            } else if (item.message == null) {
                settleRemoval(item, row.getUuid());
            }
        } else {
            item.refuse(NOT_PLATFORM_TRUSTED);
        }
    }

    /**
     * Runs one item's step so that a failure ends that item only: the bulk goes on, and what the earlier items stored
     * on the platform is still applied.
     */
    private static void perItem(BulkItem item, Runnable step) {
        try {
            step.run();
        } catch (ValidationException e) {
            item.refuse(e.getMessage());
        } catch (RuntimeException e) {
            logger.error("Trusted certificate {} could not be changed", item.reference, e);
            item.refuse(NOT_CHANGED);
        }
    }

    /** The requested references once each; a uuid sent twice, in any letter case, counts once. */
    private static List<String> distinctReferences(List<String> references) {
        Map<Object, String> byKey = new LinkedHashMap<>();
        for (String reference : references) {
            Object key = parseUuid(reference).<Object>map(uuid -> uuid).orElse(reference);
            byKey.putIfAbsent(key, reference);
        }
        return List.copyOf(byKey.values());
    }

    private static List<String> requireUuids(List<String> uuids) {
        if (uuids == null || uuids.isEmpty()) {
            throw new ValidationException("At least one trusted certificate is required");
        }
        return uuids;
    }

    /**
     * The platform side of one operation: certificates stored or removed one by one, deferred, then one apply for all.
     * A platform refusal keeps the recorded intent and shows on the row, so Re-apply can retry it.
     */
    private final class PlatformBatch {

        private final OffsetDateTime now;
        private final List<BulkItem> onPlatform = new ArrayList<>();
        private final List<BulkItem> removing = new ArrayList<>();
        private List<PlatformRecord> platformRecords;
        private final List<Withdrawal> withdrawals = new ArrayList<>();

        private PlatformBatch(OffsetDateTime now) {
            this.now = now;
        }

        private void store(BulkItem item) {
            try {
                PlatformRecord platformRecord = platformTrustManager.create(item.pem);
                if (!writer.recordPlatformUuidWhileTrustedForThePlatform(item.trustUuid, platformRecord.uuid())) {
                    withdraw(item, platformRecord.uuid());
                    return;
                }
                writer
                        .recordObservedIfIntentUnchanged(item.trustUuid, true, false, platformRecord.state(),
                                observedMessage(platformRecord), now);
                onPlatform.add(item);
            } catch (ProvisioningException e) {
                logger.warn("Platform did not store trusted certificate {}", item.trustUuid, e);
                if (writer
                        .recordObservedIfIntentUnchanged(item.trustUuid, true, false,
                                TrustedCertificatePlatformState.FAILED, PLATFORM_REFUSED, now)) {
                    item.message = PLATFORM_REFUSED;
                } else {
                    // the platform may hold the certificate although its answer was lost
                    keepRemovalToRetry(item, null, REMOVED_WHILE_STORED);
                }
            }
        }

        /**
         * Deletes what the platform stored for a row that lost its platform purpose meanwhile: a Remove that ran while
         * the create was in flight found nothing on the platform to remove, so the entry would stay trusted there.
         */
        private void withdraw(BulkItem item, String platformUuid) {
            item.refuse(REMOVED_WHILE_STORED);
            try {
                platformTrustManager.delete(platformUuid);
                withdrawals.add(new Withdrawal(item, platformUuid));
            } catch (ProvisioningException e) {
                logger
                        .warn("Platform did not remove the certificate it stored for removed trust {}", item.reference,
                                e);
                keepRemovalToRetry(item, platformUuid, WITHDRAWAL_FAILED);
            }
        }

        /** Records the removal the platform still owes, so Re-apply sends it again. */
        private void keepRemovalToRetry(BulkItem item, String platformUuid, String refusal) {
            item.refuse(refusal);
            try {
                writer.keepRemovalToRetry(item.certificateUuid(), platformUuid, REMOVAL_FAILED, now);
            } catch (RuntimeException e) {
                logger
                        .error("Could not record the removal the platform owes for trusted certificate {}",
                                item.reference, e);
            }
        }

        /** Keeps a withdrawal the deployment carries as a pending removal, so a failed deployment is retried. */
        private void trackWithdrawal(Withdrawal withdrawal) {
            try {
                writer
                        .keepPendingRemoval(withdrawal.item().certificateUuid(), withdrawal.platformUuid(),
                                TrustedCertificatePlatformState.REMOVING, null, now);
            } catch (RuntimeException e) {
                logger
                        .error("Could not record the removal the platform deploys for trusted certificate {}",
                                withdrawal.item().reference, e);
            }
        }

        /** A certificate the platform holds already takes part in the apply. */
        private void include(BulkItem item) {
            onPlatform.add(item);
        }

        private void remove(BulkItem item, String platformUuid) {
            try {
                platformTrustManager.delete(platformUuid);
                writer.recordObserved(item.trustUuid, TrustedCertificatePlatformState.REMOVING, null, now);
                removing.add(item);
            } catch (ProvisioningException e) {
                logger.warn("Platform did not remove trusted certificate {}", item.trustUuid, e);
                markRemovalFailed(item);
            }
        }

        /**
         * The platform's identifier of a row's certificate. A row whose create answer was lost has none recorded, yet
         * the platform may hold the certificate; it is then found by fingerprint, read once per operation, and
         * recorded. When the platform cannot be read the removal is marked failed, so Re-apply retries it.
         */
        private Optional<String> platformUuidOf(BulkItem item) {
            return platformUuidOf(item, item.row.getPlatformUuid());
        }

        /** The platform's identifier of a row's certificate, given the one recorded for it, if any. */
        private Optional<String> platformUuidOf(BulkItem item, String recordedPlatformUuid) {
            if (recordedPlatformUuid != null) {
                return Optional.of(recordedPlatformUuid);
            }
            String fingerprint = item.row.getCertificate().getFingerprint();
            try {
                if (platformRecords == null) {
                    platformRecords = platformTrustManager.list();
                }
            } catch (ProvisioningException e) {
                logger.warn("Could not read platform trust for trusted certificate {}", item.trustUuid, e);
                markRemovalFailed(item);
                return Optional.empty();
            }
            Optional<String> found = platformRecords
                    .stream()
                    .filter(platformRecord -> Objects.equals(fingerprint, platformRecord.fingerprintSha256()))
                    .map(PlatformRecord::uuid)
                    .findFirst();
            found.ifPresent(platformUuid -> writer.recordPlatformUuid(item.trustUuid, platformUuid));
            return found;
        }

        private void markRemovalFailed(BulkItem item) {
            writer.recordObserved(item.trustUuid, TrustedCertificatePlatformState.REMOVAL_FAILED, REMOVAL_FAILED, now);
            item.message = REMOVAL_FAILED;
        }

        /**
         * Applies the stored changes once and records the outcome on the rows still trusted for the platform. When the
         * platform cannot be asked, the items the batch carried are marked not applied: stored rows stay pending, and
         * removals and withdrawals are kept failed for Re-apply.
         */
        private void apply() {
            if (onPlatform.isEmpty() && removing.isEmpty() && withdrawals.isEmpty()) {
                return;
            }
            PlatformApplyResult result;
            try {
                result = platformTrustManager.apply();
            } catch (ProvisioningException e) {
                logger.warn("Platform did not apply trusted certificates", e);
                removing
                        .forEach(item -> writer
                                .recordObserved(item.trustUuid, TrustedCertificatePlatformState.REMOVAL_FAILED,
                                        REMOVAL_FAILED, now));
                Stream.concat(onPlatform.stream(), removing.stream()).forEach(item -> item.message = NOT_APPLIED);
                withdrawals
                        .forEach(withdrawal -> keepRemovalToRetry(withdrawal.item(), withdrawal.platformUuid(),
                                WITHDRAWAL_FAILED));
                return;
            }
            switch (result.outcome()) {
                case DEPLOYING -> {
                    onPlatform
                            .forEach(item -> writer
                                    .recordObservedIfIntentUnchanged(item.trustUuid, true, false,
                                            TrustedCertificatePlatformState.APPLYING, null, now));
                    withdrawals.forEach(this::trackWithdrawal);
                }
                case NOT_SUPPORTED -> onPlatform
                        .forEach(item -> writer
                                .recordObservedIfIntentUnchanged(item.trustUuid, true, false,
                                        TrustedCertificatePlatformState.UNKNOWN,
                                        ProvisioningPlatformTrust.NO_STATE_MESSAGE, now));
                case NOTHING_TO_APPLY -> logger.debug("Platform had nothing to apply");
            }
        }
    }

    // ── List ────────────────────────────────────────────────────────────────────

    /**
     * Reads the platform state of the rows waiting for it and stores it: rows in a transitional state and every pending
     * removal. A removal the platform finished deletes a row left without purpose. When the platform cannot be read,
     * the stored states are listed as they are.
     */
    private void refreshTransitionalRows() {
        List<PlatformWaitingRow> rows = trustedCertificateRepository.findWaitingRows(TRANSITIONAL_STATES);
        if (rows.isEmpty()) {
            return;
        }
        List<PlatformRecord> platformRecords;
        try {
            platformRecords = platformTrustManager.list();
        } catch (ProvisioningException e) {
            logger.warn("Could not read platform trust; listing the stored states", e);
            return;
        }
        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
        for (PlatformWaitingRow row : rows) {
            Optional<PlatformRecord> platformRecord = findRecord(platformRecords, row);
            if (row.platformRemovalPending()) {
                refreshRemoval(row, platformRecord.orElse(null), now);
            } else {
                // The platform removing a certificate ILM still trusts it for is drift outside ILM, never a removal
                // state of a row that keeps the platform purpose.
                platformRecord
                        .filter(found -> !REMOVAL_STATES.contains(found.state()))
                        .ifPresent(found -> writer
                                .recordObservedIfIntentUnchanged(row.uuid(), row.platform(), false, found.state(),
                                        observedMessage(found), now));
            }
        }
    }

    /**
     * Records what the platform shows for a pending removal. The row was read before the platform was, so each write
     * re-checks it and leaves a row that a restore, an update or another list changed meanwhile as it is.
     */
    private void refreshRemoval(PlatformWaitingRow row, PlatformRecord platformRecord, OffsetDateTime now) {
        if (platformRecord == null) {
            writer.settleConfirmedRemoval(row.uuid());
            return;
        }
        if (platformRecord.state() == TrustedCertificatePlatformState.REMOVAL_FAILED) {
            writer
                    .recordObservedIfIntentUnchanged(row.uuid(), false, true,
                            TrustedCertificatePlatformState.REMOVAL_FAILED, REMOVAL_FAILED, now);
        } else {
            writer.recordRemovingUnlessRemovalFailed(row.uuid(), now);
        }
    }

    /** The platform's record of a row, matched by fingerprint or, once the platform named it, by its uuid. */
    private static Optional<PlatformRecord> findRecord(List<PlatformRecord> platformRecords, PlatformWaitingRow row) {
        return platformRecords
                .stream()
                .filter(platformRecord -> Objects.equals(row.fingerprint(), platformRecord.fingerprintSha256())
                        || row.platformUuid() != null && row.platformUuid().equals(platformRecord.uuid()))
                .findFirst();
    }

    /** Core's own text for a failed state; provisioning's error text never reaches the API. */
    private static String observedMessage(PlatformRecord platformRecord) {
        return switch (platformRecord.state()) {
            case FAILED -> DEPLOYMENT_FAILED;
            case REMOVAL_FAILED -> REMOVAL_FAILED;
            default -> platformRecord.message();
        };
    }

    // ── Mapping ─────────────────────────────────────────────────────────────────

    private static TrustedCertificateDto toDto(TrustedCertificate row, boolean managed, ExpiryRule expiry) {
        TrustedCertificateDto dto = fillListFields(new TrustedCertificateDto(), row, managed, expiry);
        dto.setCertificateContent(contentOf(row.getCertificate()));
        return dto;
    }

    private static TrustedCertificateListDto toListDto(TrustedCertificate row, boolean managed, ExpiryRule expiry) {
        return fillListFields(new TrustedCertificateListDto(), row, managed, expiry);
    }

    private static <D extends TrustedCertificateListDto> D fillListFields(D dto, TrustedCertificate row,
            boolean managed, ExpiryRule expiry) {
        X509CertificateEntity certificate = row.getCertificate();
        dto.setUuid(row.getUuid().toString());
        dto.setCertificateUuid(row.getCertificateUuid().toString());
        dto.setIssuer(certificate.getIssuerDn());
        dto.setSan(certificate.getSubjectAlternativeNames());
        dto.setSerialNumber(certificate.getSerialNumber());
        dto.setSubject(certificate.getSubjectDn());
        dto.setThumbprint(certificate.getFingerprint());
        dto.setNotBefore(atUtc(certificate.getNotBefore().toInstant()));
        dto.setNotAfter(atUtc(certificate.getNotAfter().toInstant()));
        dto.setPurposes(purposesOf(row));
        if (managed && (row.isPlatform() || row.isPlatformRemovalPending())) {
            dto.setPlatformState(row.getPlatformState());
            dto.setPlatformStateMessage(row.getPlatformStateMessage());
            dto.setPlatformStateCheckedAt(row.getPlatformStateCheckedAt());
        }
        dto.setExpiring(expiry.isExpiring(certificate.getNotAfter().toInstant(), certificate.getRaProfile()));
        dto.setArchived(certificate.isArchived());
        return dto;
    }

    private static CertificateTrustDto toTrustDto(TrustedCertificate row, boolean managed) {
        CertificateTrustDto dto = new CertificateTrustDto();
        dto.setTrustedCertificateUuid(row.getUuid().toString());
        dto.setPurposes(purposesOf(row));
        if (managed && (row.isPlatform() || row.isPlatformRemovalPending())) {
            dto.setPlatformState(row.getPlatformState());
        }
        return dto;
    }

    private static Set<TrustedCertificatePurpose> purposesOf(TrustedCertificate row) {
        Set<TrustedCertificatePurpose> purposes = EnumSet.noneOf(TrustedCertificatePurpose.class);
        if (row.isValidation()) {
            purposes.add(TrustedCertificatePurpose.VALIDATION);
        }
        if (row.isPlatform()) {
            purposes.add(TrustedCertificatePurpose.PLATFORM);
        }
        return purposes;
    }

    private static TrustedCertificateSyncDto toSyncDto(Optional<TrustedCertificateSync> sync) {
        TrustedCertificateSyncDto dto = new TrustedCertificateSyncDto();
        sync.ifPresent(found -> {
            dto.setInitialImportDone(found.isInitialImportDone());
            dto.setLastSuccessfulCheckAt(found.getLastSuccessfulCheckAt());
            dto.setLastError(found.getLastError());
        });
        return dto;
    }

    private static TrustedCertificateBulkResultDto toBulkResult(List<BulkItem> items) {
        List<TrustedCertificateBulkItemDto> results = items.stream().map(BulkItem::toResult).toList();
        TrustedCertificateBulkResultDto result = new TrustedCertificateBulkResultDto();
        result.setItems(results);
        return result;
    }

    private static byte[] contentOf(Certificate certificate) {
        CertificateContent content = certificate.getCertificateContent();
        return content == null ? null : Base64.getDecoder().decode(content.getContent());
    }

    /**
     * The certificate as PEM. Its content is read with a query of its own: a lazy load outside a transaction would keep
     * the connection through the platform calls that follow.
     */
    private String pemOf(Certificate certificate) {
        Long contentId = certificate.getCertificateContentId();
        CertificateContent content = contentId == null
                ? null
                : certificateContentRepository.findById(contentId).orElse(null);
        if (content == null) {
            throw new ValidationException(NO_CONTENT);
        }
        byte[] der = Base64.getDecoder().decode(content.getContent());
        String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der);
        return "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n";
    }

    private static OffsetDateTime atUtc(Instant instant) {
        return instant.atOffset(ZoneOffset.UTC);
    }

    /**
     * Marks a certificate expiring as certificate validation does, at one moment for a whole answer. Where the
     * threshold that applies is not set, as where validation is off, {@link #DEFAULT_EXPIRING_THRESHOLD_DAYS} stands
     * in.
     */
    private record ExpiryRule(CertificateValidationSettingsDto platformValidation, Instant now) {

        static ExpiryRule current() {
            return new ExpiryRule(CertificateExpiry.platformValidationSettings(), Instant.now());
        }

        boolean isExpiring(Instant notAfter, RaProfile raProfile) {
            Integer threshold = CertificateExpiry.expiringThresholdDays(raProfile, platformValidation);
            int thresholdDays = threshold == null ? DEFAULT_EXPIRING_THRESHOLD_DAYS : threshold;
            return CertificateExpiry.isExpiring(notAfter, now, thresholdDays);
        }
    }

    /** Trusted certificates have no custom attributes, so only their own properties filter the list. */
    private static void requirePropertyFilters(List<SearchFilterRequestDto> filters) {
        filters
                .stream()
                .filter(searchFilter -> searchFilter.getFieldSource() != FilterFieldSource.PROPERTY)
                .findFirst()
                .ifPresent(searchFilter -> {
                    if (searchFilter.getFieldSource() == null) {
                        throw new ValidationException("A filter must name the source of its field");
                    }
                    throw new ValidationException(
                            "Trusted certificates are filtered by their own properties only, not by %s fields"
                                    .formatted(searchFilter.getFieldSource().getLabel()));
                });
    }

    /**
     * The order a list request asked for, subject ascending when it named none. Only fields published as sortable are
     * accepted, because the listing sorts in its own code rather than through the configurable columns.
     */
    private static SortSpecification sortOf(SearchSortRequestDto sort) {
        if (sort == null) {
            return new SortSpecification(FilterFieldSource.PROPERTY, FilterField.TRUSTED_CERTIFICATE_SUBJECT_DN.name(),
                    SortDirection.ASC, Resource.TRUSTED_CERTIFICATE, null);
        }
        boolean sortable = sort.getFieldSource() == FilterFieldSource.PROPERTY
                && ListFields.SORTABLE.stream().anyMatch(field -> field.name().equals(sort.getFieldIdentifier()));
        if (!sortable) {
            throw new ValidationException(
                    "Field %s cannot be used to order this listing.".formatted(sort.getFieldIdentifier()));
        }
        SortDirection direction = sort.getDirection() == null ? SortDirection.ASC : sort.getDirection();
        return new SortSpecification(FilterFieldSource.PROPERTY, sort.getFieldIdentifier(), direction,
                Resource.TRUSTED_CERTIFICATE, null);
    }

    /** A list field as the searchable fields publish it, with the listing's own sortable flag. */
    private static SearchFieldDataDto searchFieldOf(FilterField field) {
        SearchFieldDataDto searchField = field.getEnumClass() == null
                ? SearchHelper.prepareSearch(field)
                : SearchHelper.prepareSearch(field, field.getEnumValues());
        searchField.setSortable(ListFields.SORTABLE.contains(field));
        return searchField;
    }

    private static Optional<UUID> parseUuid(String value) {
        try {
            return Optional.of(UUID.fromString(value));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private record Purposes(boolean validation, boolean platform) {

        static Purposes of(Set<TrustedCertificatePurpose> purposes) {
            if (purposes == null || purposes.isEmpty()) {
                throw new ValidationException("At least one purpose is required");
            }
            return new Purposes(purposes.contains(TrustedCertificatePurpose.VALIDATION),
                    purposes.contains(TrustedCertificatePurpose.PLATFORM));
        }
    }

    /**
     * The list's search and sort fields, held apart so that loading the service does not initialize
     * {@link FilterField}: its metamodel references are set only once JPA has started.
     */
    private static final class ListFields {

        private static final List<FilterField> SEARCHABLE = List
                .of(FilterField.TRUSTED_CERTIFICATE_SUBJECT_DN, FilterField.TRUSTED_CERTIFICATE_ISSUER_DN,
                        FilterField.TRUSTED_CERTIFICATE_SERIAL_NUMBER, FilterField.TRUSTED_CERTIFICATE_FINGERPRINT,
                        FilterField.TRUSTED_CERTIFICATE_PURPOSE, FilterField.TRUSTED_CERTIFICATE_PLATFORM_STATE,
                        FilterField.TRUSTED_CERTIFICATE_ARCHIVED, FilterField.TRUSTED_CERTIFICATE_EXPIRES);
        private static final Set<FilterField> SORTABLE = EnumSet
                .of(FilterField.TRUSTED_CERTIFICATE_SUBJECT_DN, FilterField.TRUSTED_CERTIFICATE_ISSUER_DN,
                        FilterField.TRUSTED_CERTIFICATE_SERIAL_NUMBER, FilterField.TRUSTED_CERTIFICATE_EXPIRES);

        private ListFields() {
        }
    }

    /** A certificate the platform stored for trust removed meanwhile, and asked to delete again. */
    private record Withdrawal(BulkItem item, String platformUuid) {
    }

    /** One requested certificate of a bulk operation, carried through its steps. */
    private static final class BulkItem {

        private final String reference;
        private X509CertificateEntity certificate;
        private TrustedCertificate row;
        private String pem;
        private UUID trustUuid;
        private String refusal;
        private String message;

        private BulkItem(String reference) {
            this.reference = reference;
        }

        private static BulkItem of(TrustedCertificate row) {
            BulkItem item = new BulkItem(row.getUuid().toString());
            item.row = row;
            item.trustUuid = row.getUuid();
            return item;
        }

        private boolean isAccepted() {
            return refusal == null;
        }

        private UUID certificateUuid() {
            return certificate != null ? certificate.getUuid() : row.getCertificateUuid();
        }

        private void refuse(String reason) {
            this.refusal = reason;
        }

        private TrustedCertificateBulkItemDto toResult() {
            TrustedCertificateBulkItemDto result = new TrustedCertificateBulkItemDto();
            result.setReference(reference);
            result.setSuccess(isAccepted());
            if (isAccepted()) {
                result.setUuid(trustUuid == null ? null : trustUuid.toString());
                result.setMessage(message);
            } else {
                result.setMessage(refusal);
            }
            return result;
        }
    }
}
