package com.otilm.core.integration.cbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetType;
import com.otilm.api.model.core.cryptoasset.PqcVerdict;
import com.otilm.core.cbom.ingest.CbomAssetDetachService;
import com.otilm.core.cbom.ingest.CbomAssetIngestService;
import com.otilm.core.cbom.ingest.CbomIngestTestFixtures;
import com.otilm.core.cbom.pqc.PqcDecision;
import com.otilm.core.cbom.pqc.PqcVerdictExplainer;
import com.otilm.core.cbom.pqc.PqcVerdictSweeper;
import com.otilm.core.cbom.sync.CbomSyncPolicy;
import com.otilm.core.dao.entity.Cbom;
import com.otilm.core.dao.entity.cbom.CryptoAsset;
import com.otilm.core.dao.entity.cbom.CryptoAssetReference;
import com.otilm.core.dao.repository.CbomRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetReferenceRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetSourceRepository;
import com.otilm.core.model.cbom.CryptoAssetReferenceKind;
import com.otilm.core.model.cbom.PqcStaleVerdictRow;
import com.otilm.core.service.writer.cbom.CryptoAssetSourceWriter;
import com.otilm.core.service.writer.cbom.CryptoAssetWriter;
import com.otilm.core.util.BaseSpringBootTest;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

/**
 * The references a certificate and a protocol make are resolved while the document is in hand and recorded against the
 * source that made them.
 */
class CryptoAssetReferenceIngestITest extends BaseSpringBootTest {

    private static final OffsetDateTime NOW = OffsetDateTime.parse("2026-09-29T10:00:00Z");

    private static final CbomSyncPolicy POLICY = CbomSyncPolicy.DEFAULTS;

    private static final String KEY = """
            {"type":"cryptographic-asset","bom-ref":"key-rsa","name":"RSA-2048 public key",
             "cryptoProperties":{"assetType":"related-crypto-material",
              "relatedCryptoMaterialProperties":{"type":"public-key","size":2048,"algorithmRef":"alg-sig"}}}""";

    private static final String SIGNATURE = """
            {"type":"cryptographic-asset","bom-ref":"alg-sig","name":"SHA256withRSA",
             "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature"}}}""";

    private static final String AES = """
            {"type":"cryptographic-asset","bom-ref":"alg-aes","name":"AES-256-GCM",
             "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"ae"}}}""";

    private static final String PROTOCOL = """
            {"type":"cryptographic-asset","bom-ref":"tls","name":"TLSv1.3",
             "cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.3",
              "cipherSuites":[{"name":"TLS_AES_256_GCM_SHA384","identifiers":["0x13","0x02"],
                               "algorithms":["alg-aes","not-in-this-document"]}]}}}""";

    @Autowired
    private CbomAssetIngestService ingestService;

    @Autowired
    private CbomAssetDetachService detachService;

    @Autowired
    private CbomRepository cbomRepository;

    @Autowired
    private CryptoAssetRepository assetRepository;

    @Autowired
    private CryptoAssetSourceRepository sourceRepository;

    @Autowired
    private CryptoAssetReferenceRepository referenceRepository;

    @Autowired
    private CryptoAssetWriter assetWriter;

    @Autowired
    private PqcVerdictSweeper sweeper;

    @Autowired
    private PqcVerdictExplainer explainer;

    @Autowired
    private CryptoAssetSourceWriter sourceWriter;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    private Cbom cbom;

    @BeforeEach
    void seedCbom() {
        Cbom header = new Cbom();
        header.setSerialNumber("urn:uuid:references");
        header.setVersion(1);
        header.setSpecVersion("1.7");
        cbom = cbomRepository.save(header);
    }

    @Test
    void aCertificateAndAProtocolRecordWhatTheirReferencesResolveTo() {
        ingest(certificate("\"subjectPublicKeyRef\":\"key-rsa\",\"signatureAlgorithmRef\":\"alg-sig\""), KEY, SIGNATURE,
                AES, PROTOCOL);

        assertThat(referencesOf(CryptographicAssetType.CERTIFICATE))
                .extracting(CryptoAssetReference::getKind, CryptoAssetReference::getOrdinal,
                        CryptoAssetReference::getRef, CryptoAssetReference::getTargetAssetUuid)
                .containsExactly(
                        tuple(CryptoAssetReferenceKind.SUBJECT_PUBLIC_KEY, 0, "key-rsa", named("rsa-2048 public key")),
                        tuple(CryptoAssetReferenceKind.SIGNATURE_ALGORITHM, 0, "alg-sig", named("sha256withrsa")));
        assertThat(referencesOf(CryptographicAssetType.PROTOCOL))
                .extracting(CryptoAssetReference::getOrdinal, CryptoAssetReference::getRef,
                        CryptoAssetReference::getSuite, CryptoAssetReference::getTargetAssetUuid)
                .containsExactly(tuple(0, "alg-aes", "0x1302", named("aes-256-gcm")),
                        tuple(1, "not-in-this-document", "0x1302", null));
    }

    /**
     * The ingest stamps the referrers after their references, so a certificate reads its key's verdict and a protocol
     * with a suite algorithm outside the document defers rather than reading ready.
     */
    @Test
    void theIngestStampsCertificatesAndProtocolsFromWhatTheyReference() {
        ingest(certificate("\"subjectPublicKeyRef\":\"key-rsa\",\"signatureAlgorithmRef\":\"alg-sig\""), KEY, SIGNATURE,
                AES, PROTOCOL);

        CryptoAsset key = assetRepository.findById(named("rsa-2048 public key")).orElseThrow();
        CryptoAsset certificate = only(CryptographicAssetType.CERTIFICATE);
        assertThat(key.getPqcVerdict()).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(certificate.getPqcVerdict()).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(certificate.getPqcRuleId()).startsWith("CERT-");
        assertThat(certificate.getPqcReferencedAssetUuid()).isNotNull();
        assertThat(certificate.getPqcEvaluatedFields()).containsEntry("subjectPublicKeyRef", "key-rsa");

        CryptoAsset protocol = only(CryptographicAssetType.PROTOCOL);
        assertThat(protocol.getPqcRuleId()).isEqualTo("PROTOCOL-SUITE-UNRESOLVED");
        assertThat(protocol.getPqcVerdict()).isEqualTo(PqcVerdict.UNKNOWN);
        assertThat(protocol.getPqcEvaluatedFields()).containsEntry("unresolvedRefs", List.of("not-in-this-document"));
    }

    @Test
    void reportsNotReady_whenCertificateReferencesRsaAsItsSubjectKey() {
        // given
        String certificate = certificate("\"subjectPublicKeyRef\":\"alg-sig\"");

        // when
        ingest(certificate, SIGNATURE);
        CryptoAsset algorithm = namedAsset("sha256withrsa");
        CryptoAsset row = only(CryptographicAssetType.CERTIFICATE);
        PqcDecision recomputed = explainer.explain(row.getUuid()).orElseThrow().explanation().decision();

        // then
        assertThat(algorithm.getPqcVerdict()).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(row.getPqcVerdict()).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(row.getPqcRuleId()).isEqualTo("CERT-SUBJECT-KEY");
        assertThat(row.getPqcReferencedAssetUuid()).isEqualTo(algorithm.getUuid());
        assertThat(row.getPqcEvaluatedFields()).containsEntry("subjectPublicKeyRef", "alg-sig");
        assertThat(recomputed.verdict()).isEqualTo(row.getPqcVerdict());
        assertThat(recomputed.ruleId()).isEqualTo(row.getPqcRuleId());
        assertThat(recomputed.referencedAssetUuid()).isEqualTo(row.getPqcReferencedAssetUuid());
        assertThat(recomputed.evaluatedFields()).isEqualTo(row.getPqcEvaluatedFields());
    }

    /** A referrer's verdict is its target's, so a target evaluated after it puts it back on the sweep's work list. */
    @Test
    void reoffersReferrer_whenTargetIsEvaluatedLater() {
        ingest(certificate("\"subjectPublicKeyRef\":\"key-rsa\""), KEY, SIGNATURE);
        UUID certificate = only(CryptographicAssetType.CERTIFICATE).getUuid();
        UUID key = named("rsa-2048 public key");
        assertThat(workList()).doesNotContain(certificate, key);

        assetWriter.applyPqcVerdict(key, PqcVerdict.READY, "LATER-RULE", "re-evaluated", Map.of());

        assertThat(workList()).contains(certificate);
    }

    /**
     * A rule change re-offers every row, so one sweep batch restamps a certificate and its key in one transaction: the
     * certificate is decided from the key's verdict as read before the batch, and both land at one
     * {@code CURRENT_TIMESTAMP}. The certificate must come back once the key has moved, however the two stamps compare.
     */
    @Test
    void reoffersCertificate_whenSameSweepRestampsItsKey() {
        ingest(certificate("\"subjectPublicKeyRef\":\"key-rsa\""), KEY, SIGNATURE);
        UUID certificate = only(CryptographicAssetType.CERTIFICATE).getUuid();
        UUID key = named("rsa-2048 public key");
        stampAsIfByAnOlderRuleSet(key, "READY", "AN-OLDER-RULE", null);
        stampAsIfByAnOlderRuleSet(certificate, "READY", "CERT-SUBJECT-KEY", key + ":READY:AN-OLDER-RULE:");

        sweeper.sweep();

        assertThat(assetRepository.findById(key).orElseThrow().getPqcVerdict()).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(assetRepository.findById(certificate).orElseThrow().getPqcRuleId())
                .describedAs("decided from the key's verdict as it stood before the batch: ready, so deferred for "
                        + "the missing signature algorithm")
                .isEqualTo("CERT-NO-SIGNATURE-RECORDED");
        assertThat(workList())
                .describedAs("the key moved under the certificate's verdict")
                .containsExactly(certificate);

        sweeper.sweep();

        assertThat(assetRepository.findById(certificate).orElseThrow().getPqcVerdict()).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(workList()).isEmpty();
    }

    /** A target that leaves the inventory changes what the referrer's verdict rests on, so the referrer comes back. */
    @Test
    void reoffersReferrer_whenReferenceTargetLeavesInventory() {
        ingest(certificate("\"subjectPublicKeyRef\":\"key-rsa\""), KEY, SIGNATURE);
        UUID certificate = only(CryptographicAssetType.CERTIFICATE).getUuid();
        UUID key = named("rsa-2048 public key");
        assertThat(workList()).isEmpty();

        jdbcTemplate.update("DELETE FROM " + dbSchema + ".crypto_asset WHERE uuid = ?", key);

        assertThat(workList()).containsExactly(certificate);
        sweeper.sweep();
        assertThat(assetRepository.findById(certificate).orElseThrow().getPqcRuleId())
                .isEqualTo("CERT-REFERENCE-UNRESOLVED");
    }

    /** An older observation of the same document keeps neither its payload nor its references. */
    @Test
    void preservesNewerReferences_whenOlderDocumentIsReplayed() {
        ingest(certificate("\"subjectPublicKeyRef\":\"key-rsa\""), KEY, SIGNATURE);

        JsonNode older = CbomIngestTestFixtures
                .read("{\"components\":["
                        + certificate("\"subjectPublicKeyRef\":\"key-rsa\",\"signatureAlgorithmRef\":\"alg-sig\"") + ","
                        + KEY + "," + SIGNATURE + "]}");
        ingestService.ingest(cbom.getUuid(), older, NOW.minusDays(1), POLICY);

        assertThat(referencesOf(CryptographicAssetType.CERTIFICATE))
                .extracting(CryptoAssetReference::getKind)
                .containsExactly(CryptoAssetReferenceKind.SUBJECT_PUBLIC_KEY);
    }

    @Test
    void usesReferencedVerdict_whenLegacyKeyNameClaimsReadiness() {
        cbom.setSpecVersion("1.6");
        cbomRepository.save(cbom);
        String namedKey = KEY.replace("RSA-2048 public key", "slh-dsa-sha2-128s");
        ingest(namedKey, SIGNATURE.replace("SHA256withRSA", "ECDSA P-256"),
                KEY
                        .replace("key-rsa", "unreferenced")
                        .replace("RSA-2048 public key", "ml-dsa-87")
                        .replace(",\"algorithmRef\":\"alg-sig\"", ""));

        CryptoAsset key = namedAsset("slh-dsa-sha2-128s");
        assertThat(key.getPqcVerdict()).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(key.getPqcReferencedAssetUuid()).isEqualTo(named("ecdsa p-256"));
        assertThat(key.getPqcEvaluatedFields()).containsEntry("keyAlgorithmRef", "alg-sig");
        assertThat(namedAsset("ml-dsa-87").getPqcVerdict()).isEqualTo(PqcVerdict.UNKNOWN);

        var recomputed = explainer.explain(key.getUuid()).orElseThrow().explanation().decision();
        assertThat(recomputed.verdict()).isEqualTo(key.getPqcVerdict());
        assertThat(recomputed.referencedAssetUuid()).isEqualTo(key.getPqcReferencedAssetUuid());
        assertThat(recomputed.evaluatedFields()).isEqualTo(key.getPqcEvaluatedFields());
    }

    @Test
    void reportsNotReady_whenGenericKeyIsUndersizedForReadyCipher() {
        // given
        String key = KEY
                .replace("RSA-2048 public key", "opaque key")
                .replace("public-key", "key")
                .replace("2048", "64")
                .replace("alg-sig", "alg-aes");

        // when
        ingest(key, AES);
        CryptoAsset keyRow = namedAsset("opaque key");
        PqcDecision recomputed = explainer.explain(keyRow.getUuid()).orElseThrow().explanation().decision();

        // then
        assertThat(namedAsset("aes-256-gcm").getPqcVerdict()).isEqualTo(PqcVerdict.READY);
        assertThat(keyRow.getPqcVerdict()).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(keyRow.getPqcRuleId()).isEqualTo("MATERIAL-SYMMETRIC-WEAK");
        assertThat(keyRow.getPqcEvaluatedFields())
                .containsEntry("materialType", "key")
                .containsEntry("materialSize", 64);

        assertThat(recomputed.verdict()).isEqualTo(keyRow.getPqcVerdict());
        assertThat(recomputed.evaluatedFields()).isEqualTo(keyRow.getPqcEvaluatedFields());
    }

    @Test
    void propagatesVerdictToCertificate_whenTypedKeyAlgorithmChanges() {
        String pqSignature = SIGNATURE.replace("alg-sig", "pq-sig").replace("SHA256withRSA", "ML-DSA-87");
        String typedKey = KEY
                .replace("RSA-2048 public key", "opaque public key")
                .replace("\"algorithmRef\":\"alg-sig\"",
                        "\"algorithmRef\":\"alg-sig\",\"relatedCryptographicAssets\":[{\"type\":\"algorithm\",\"ref\":\"pq-sig\"}]");
        ingest(certificate("\"subjectPublicKeyRef\":\"key-rsa\",\"signatureAlgorithmRef\":\"pq-sig\""), typedKey,
                SIGNATURE, pqSignature);
        CryptoAsset certificate = only(CryptographicAssetType.CERTIFICATE);
        UUID key = named("opaque public key");
        UUID algorithm = named("ml-dsa-87");
        assertThat(certificate.getPqcVerdict()).isEqualTo(PqcVerdict.READY);
        assertThat(certificate.getPqcReferencedAssetUuid()).isEqualTo(key);
        assertThat(assetRepository.findById(key).orElseThrow().getPqcReferencedAssetUuid()).isEqualTo(algorithm);
        assertThat(workList()).isEmpty();

        assetWriter.applyPqcVerdict(algorithm, PqcVerdict.NOT_READY, "UPDATED-RULE", "updated verdict", Map.of());
        assertThat(workList()).containsExactlyInAnyOrder(key, certificate.getUuid());
        sweeper.sweep();
        sweeper.sweep();

        assertThat(assetRepository.findById(key).orElseThrow().getPqcVerdict()).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(assetRepository.findById(certificate.getUuid()).orElseThrow().getPqcVerdict())
                .isEqualTo(PqcVerdict.NOT_READY);
        assertThat(workList()).isEmpty();
    }

    @Test
    void selectsWeakestTlsGroup_whenProtocolOffersClassicalAndPostQuantumGroups() {
        // given
        String tls = PROTOCOL
                .replace(",\"not-in-this-document\"", "")
                .replace("\"algorithms\":[\"alg-aes\"]",
                        "\"algorithms\":[\"alg-aes\"],\"tlsGroups\":[\"X25519MLKEM768\",\"x25519\"]");

        // when
        ingest(AES, tls);
        CryptoAsset tlsRow = namedAsset("tlsv1.3");
        PqcDecision recomputed = explainer.explain(tlsRow.getUuid()).orElseThrow().explanation().decision();

        // then
        assertThat(tlsRow.getPqcVerdict()).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(tlsRow.getPqcEvaluatedFields()).containsEntry("tlsGroup", "x25519");
        assertThat(recomputed.evaluatedFields()).isEqualTo(tlsRow.getPqcEvaluatedFields());
    }

    @ParameterizedTest
    @ValueSource(strings = {"[\"group-pq\"]", "[{\"algorithm\":\"group-pq\"}]"})
    void usesIkev2AlgorithmReference_whenKeyExchangeIsRecorded(String keyExchanges) {
        // given
        String group = SIGNATURE
                .replace("alg-sig", "group-pq")
                .replace("SHA256withRSA", "ML-KEM-768")
                .replace("signature", "kem");
        String ike = """
                {"type":"cryptographic-asset","bom-ref":"ike","name":"IKEv2",
                 "cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"ike","version":"2",
                  "ikev2TransformTypes":{"ke":%s}}}}""".formatted(keyExchanges);

        // when
        ingest(ike, group);
        CryptoAsset ikeRow = namedAsset("ikev2");
        PqcDecision recomputed = explainer.explain(ikeRow.getUuid()).orElseThrow().explanation().decision();

        // then
        assertThat(ikeRow.getPqcVerdict()).isEqualTo(PqcVerdict.READY);
        assertThat(ikeRow.getPqcReferencedAssetUuid()).isEqualTo(named("ml-kem-768"));
        assertThat(ikeRow.getPqcEvaluatedFields()).containsEntry("ikev2KeyExchangeRefs", List.of("group-pq"));
        assertThat(recomputed.verdict()).isEqualTo(PqcVerdict.READY);
        assertThat(recomputed.referencedAssetUuid()).isEqualTo(ikeRow.getPqcReferencedAssetUuid());
        assertThat(recomputed.evaluatedFields()).isEqualTo(ikeRow.getPqcEvaluatedFields());
    }

    @Test
    void selectsClassicalOffer_whenLegacyAndTypedReferencesCoexist() {
        String pq = SIGNATURE
                .replace("alg-sig", "pq-ke")
                .replace("SHA256withRSA", "ML-KEM-768")
                .replace("signature", "kem");
        String classical = SIGNATURE
                .replace("alg-sig", "legacy-ke")
                .replace("SHA256withRSA", "X25519")
                .replace("signature", "key-agree");
        String protocol = """
                {"type":"cryptographic-asset","bom-ref":"tls","name":"TLSv1.3",
                 "cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.3",
                  "relatedCryptographicAssets":[{"type":"algorithm","ref":"pq-ke"}],
                  "cryptoRefArray":["legacy-ke","pq-ke"]}}}""";
        ingest(protocol, pq, classical);

        CryptoAsset tls = namedAsset("tlsv1.3");
        assertThat(tls.getPqcVerdict()).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(tls.getPqcReferencedAssetUuid()).isEqualTo(named("x25519"));
        assertThat(tls.getPqcEvaluatedFields())
                .containsEntry("protocolAlgorithmRefs", List.of("pq-ke", "legacy-ke"))
                .containsEntry("protocolAlgorithmRef", "legacy-ke");
    }

    @Test
    void returnsUnknown_whenKeyReferencesCycle() {
        String first = KEY
                .replace("key-rsa", "first")
                .replace("alg-sig", "second")
                .replace("RSA-2048 public key", "first key");
        String second = KEY
                .replace("key-rsa", "second")
                .replace("alg-sig", "first")
                .replace("RSA-2048 public key", "second key");
        ingest(first, second);

        assertThat(List.of(namedAsset("first key"), namedAsset("second key"))).allSatisfy(key -> {
            assertThat(key.getPqcVerdict()).isEqualTo(PqcVerdict.UNKNOWN);
            assertThat(key.getPqcRuleId()).isEqualTo("KEY-NO-ALGORITHM");
            assertThat(key.getPqcReferencedAssetUuid()).isNull();
        });
        assertThat(workList()).isEmpty();
    }

    private CryptoAsset namedAsset(String name) {
        return assetRepository.findById(named(name)).orElseThrow();
    }

    /** What a rule-change migration leaves: a verdict from the old rules, on a row whose revision it advanced. */
    private void stampAsIfByAnOlderRuleSet(UUID uuid, String verdict, String ruleId, String referenceBasis) {
        jdbcTemplate
                .update("UPDATE " + dbSchema + ".crypto_asset SET pqc_verdict = ?, pqc_rule_id = ?, "
                        + "pqc_reference_basis = ?, pqc_evaluated_revision = input_revision, "
                        + "input_revision = input_revision + 1 WHERE uuid = ?", verdict, ruleId, referenceBasis, uuid);
    }

    /**
     * A payload write whose transaction began before a sweep's and committed after it: its {@code i_upd} is earlier
     * than the stamp's {@code pqc_evaluated_at}. Staged by pushing the stamp's time forward, which is the state such a
     * pair leaves. The row must come back, because the verdict describes a revision it no longer has.
     */
    @Test
    void anInputWriteStampedEarlierThanTheVerdictStillPutsTheRowBackOnTheWorkList() {
        ingest(KEY);
        UUID key = named("rsa-2048 public key");
        jdbcTemplate
                .update("UPDATE " + dbSchema + ".crypto_asset SET pqc_evaluated_at = CURRENT_TIMESTAMP + INTERVAL "
                        + "'1 day' WHERE uuid = ?", key);
        assertThat(workList()).isEmpty();

        sourceWriter
                .upsertSource(key, cbom.getUuid(),
                        Map.of("relatedCryptoMaterialProperties", Map.of("type", "public-key", "size", 4096)),
                        List.of(), NOW.plusDays(1));

        assertThat(workList()).describedAs("the payload moved after the verdict was taken").contains(key);
    }

    /** The ingest takes row locks in the order the database sorts uuids, which is the sweep's order. */
    @Test
    void theIngestOrdersUuidsTheWayTheDatabaseDoes() {
        List<UUID> uuids = new ArrayList<>();
        for (int i = 0; i < 64; i++) {
            uuids.add(UUID.randomUUID());
        }
        uuids.add(UUID.fromString("7fffffff-ffff-4fff-bfff-ffffffffffff"));
        uuids.add(UUID.fromString("80000000-0000-4000-8000-000000000000"));

        List<UUID> byDatabase = jdbcTemplate
                .queryForList("SELECT u FROM unnest(CAST(? AS uuid[])) AS u ORDER BY u", UUID.class,
                        (Object) uuids.stream().map(UUID::toString).toArray(String[]::new));

        assertThat(uuids.stream().sorted(CbomAssetIngestService.DATABASE_UUID_ORDER).toList()).isEqualTo(byDatabase);
    }

    /**
     * A key in a later batch than its certificate has no row until that batch lands, which is why the references are
     * written after every batch rather than inside one.
     */
    @Test
    void aCertificateResolvesAKeyThatLandsInALaterBatch() {
        JsonNode document = CbomIngestTestFixtures
                .read("{\"components\":[" + certificate("\"subjectPublicKeyRef\":\"key-rsa\"") + "," + KEY + ","
                        + SIGNATURE + "]}");
        assertThat(ingestService.ingest(cbom.getUuid(), document, NOW, CbomIngestTestFixtures.policy(1)))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);

        assertThat(referencesOf(CryptographicAssetType.CERTIFICATE))
                .extracting(CryptoAssetReference::getTargetAssetUuid)
                .containsExactly(named("rsa-2048 public key"));
        assertThat(only(CryptographicAssetType.CERTIFICATE).getPqcRuleId()).isEqualTo("CERT-SUBJECT-KEY");
    }

    /**
     * The key-exchange gate reads a target's primitive, which a later report can fill in without moving its verdict, so
     * the primitive is part of what the protocol's verdict rests on.
     */
    @Test
    void aTargetWhosePrimitiveChangesPutsTheProtocolBackOnTheWorkList() {
        ingest(AES, PROTOCOL.replace(",\"not-in-this-document\"", ""));
        UUID protocol = only(CryptographicAssetType.PROTOCOL).getUuid();
        assertThat(only(CryptographicAssetType.PROTOCOL).getPqcRuleId()).isEqualTo("PROTOCOL-NO-KEY-EXCHANGE");
        assertThat(workList()).isEmpty();

        jdbcTemplate
                .update("UPDATE " + dbSchema + ".crypto_asset SET primitive = 'kem' WHERE uuid = ?",
                        named("aes-256-gcm"));

        assertThat(workList()).contains(protocol);
    }

    /** A 1.7 entry wins over the 1.6 field, and two entries of one kind name nothing. */
    @Test
    void twoRelatedKeysOfOneCertificateResolveToNothing() {
        ingest(certificate("\"subjectPublicKeyRef\":\"alg-sig\",\"relatedCryptographicAssets\":["
                + "{\"type\":\"publicKey\",\"ref\":\"key-rsa\"},{\"type\":\"public-key\",\"ref\":\"alg-sig\"}]"), KEY,
                SIGNATURE);

        assertThat(referencesOf(CryptographicAssetType.CERTIFICATE))
                .extracting(CryptoAssetReference::getRef, CryptoAssetReference::getTargetAssetUuid)
                .containsExactly(tuple("key-rsa", null), tuple("alg-sig", null));
    }

    @Test
    void aNewVersionReplacesTheReferencesTheDocumentNoLongerMakes() {
        ingest(certificate("\"subjectPublicKeyRef\":\"key-rsa\",\"signatureAlgorithmRef\":\"alg-sig\""), KEY,
                SIGNATURE);

        Cbom newer = new Cbom();
        newer.setSerialNumber(cbom.getSerialNumber());
        newer.setVersion(cbom.getVersion() + 1);
        newer.setSpecVersion(cbom.getSpecVersion());
        cbom = cbomRepository.save(newer);
        ingest(certificate("\"subjectPublicKeyRef\":\"key-rsa\""), KEY, SIGNATURE);

        assertThat(referencesOf(CryptographicAssetType.CERTIFICATE))
                .extracting(CryptoAssetReference::getKind)
                .containsExactly(CryptoAssetReferenceKind.SUBJECT_PUBLIC_KEY);
        assertThat(referenceRepository.findAll()).hasSize(2);
    }

    @Test
    void removesSourceReferences_whenDocumentIsWithdrawn() {
        ingest(certificate("\"subjectPublicKeyRef\":\"key-rsa\""), KEY, SIGNATURE);
        assertThat(referenceRepository.count()).isEqualTo(2);

        detachService.withdraw(cbom.getUuid(), POLICY.assetBatchSize());

        assertThat(referenceRepository.count()).isZero();
    }

    private void ingest(String... components) {
        JsonNode document = CbomIngestTestFixtures.read("{\"components\":[" + String.join(",", components) + "]}");
        assertThat(ingestService.ingest(cbom.getUuid(), document, NOW, POLICY))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
    }

    private static String certificate(String members) {
        return "{\"type\":\"cryptographic-asset\",\"bom-ref\":\"cert\",\"name\":\"example.com\","
                + "\"cryptoProperties\":{\"assetType\":\"certificate\",\"certificateProperties\":{"
                + "\"subjectName\":\"CN=example.com,O=Example\",\"issuerName\":\"CN=Example CA,O=Example\"," + members
                + "}}}";
    }

    private List<CryptoAssetReference> referencesOf(CryptographicAssetType type) {
        CryptoAsset asset = assetRepository
                .findAll()
                .stream()
                .filter(row -> row.getAssetType() == type)
                .findFirst()
                .orElseThrow();
        UUID source = sourceRepository
                .findByAssetUuidAndCbomUuid(asset.getUuid(), cbom.getUuid())
                .orElseThrow()
                .getUuid();
        return referenceRepository
                .findAll()
                .stream()
                .filter(reference -> reference.getSourceUuid().equals(source))
                .sorted(Comparator
                        .comparing(CryptoAssetReference::getKind)
                        .thenComparing(CryptoAssetReference::getOrdinal))
                .toList();
    }

    private CryptoAsset only(CryptographicAssetType type) {
        return assetRepository.findAll().stream().filter(row -> row.getAssetType() == type).findFirst().orElseThrow();
    }

    private List<UUID> workList() {
        return assetRepository.staleVerdictRows(new UUID(0L, 0L), 100).stream().map(PqcStaleVerdictRow::uuid).toList();
    }

    private UUID named(String name) {
        return assetRepository
                .findAll()
                .stream()
                .filter(row -> name.equals(row.getName()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("no asset named " + name))
                .getUuid();
    }
}
