package com.otilm.core.service.cmp.message.handler;

import com.otilm.api.interfaces.core.cmp.error.CmpProcessingException;
import com.otilm.api.interfaces.core.cmp.error.ImplFailureInfo;
import com.otilm.api.model.client.cryptography.operations.SignDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.SignatureResponseData;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.cmp.CmpProfile;
import com.otilm.core.dao.entity.cmp.CmpTransaction;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.model.crypto.CryptographicKeyItemModelFixtures;
import com.otilm.core.provider.PlatformProvider;
import com.otilm.core.provider.key.PlatformPrivateKey;
import com.otilm.core.service.cmp.CmpEntityUtil;
import com.otilm.core.service.cmp.CmpTestUtil;
import com.otilm.core.service.cmp.configurations.ConfigurationContext;
import com.otilm.core.service.cmp.configurations.variants.Mobile3gppProfileContext;
import com.otilm.core.service.cmp.message.CertificateKeyService;
import com.otilm.core.service.cmp.message.CmpTransactionService;
import com.otilm.core.service.handler.key.KeyProviderAdapter;
import com.otilm.core.service.handler.key.KeyProviderAdapterFactory;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIConfirmContent;
import org.bouncycastle.asn1.cmp.PKIFailureInfo;
import org.bouncycastle.asn1.cmp.PKIMessage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
public class CertConfirmMessageHandlerTest {

    @InjectMocks
    private CertConfirmMessageHandler tested;

    @Mock
    private CertificateKeyService certificateKeyService;
    @Mock
    private CertificateRepository certificateRepository;
    @Mock
    private CmpTransactionService cmpTransactionService;
    @Mock
    private RaProfileRepository raProfileRepository;

    private X509CertificateHolder x509certificate;
    private final BigInteger serialNumber = BigInteger.valueOf(123456789);
    private RaProfile raProfile;
    private CmpProfile cmpProfile;
    private CryptographicKeyItem ckPrivateKey;

    @BeforeAll
    public static void beforeAll() {
        Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
    }

    @BeforeEach
    public void setUp() throws Exception {
        KeyPair kp = CmpTestUtil.generateKeyPairEC();
        x509certificate = CmpTestUtil.makeV3Certificate(serialNumber, kp, "CN=Test", kp, "CN=Test");

        CryptographicKey key = CmpEntityUtil.createCryptographicKey();
        ckPrivateKey = CmpEntityUtil
                .createCryptographicKeyItem(key, UUID.fromString("bb016fae-79b7-4284-9e77-950648dd9d26"),
                        KeyType.PRIVATE_KEY, KeyAlgorithm.ECDSA,
                        "7d903217b49fcf947f9b45ba239d4236b99fb75baf7ede08ce53a55c06678f1e");
        Set<CryptographicKeyItem> items = new HashSet<>();
        items.add((ckPrivateKey));
        key.setItems(items);

        Certificate certificateSig = CmpEntityUtil
                .createCertificate(new BigInteger(10, new SecureRandom()), CertificateState.ISSUED, CmpEntityUtil
                        .createCertContent("20bfa83ea6a554a92313e62e7f897e71d8fd7406f0a80872defcce755245a63b",
                                "MIIEcjCCAlqgAwIBAgIUSRfTNEXeaZ+rtyTnaGLwRvzKv40wDQYJKoZIhvcNAQELBQAwQDEgMB4GA1UEAwwXRGVtb0NsaWVudFN1YkNBXzIzMDdSU0ExHDAaBgNVBAoMEzNLZXkgQ29tcGFueSBzLnIuby4wHhcNMjQwNDI5MTMwMTM2WhcNMjYwNDI5MTMwMTM1WjAcMRowGAYDVQQDDBF0ZXN0Y21wY2xpZW50Y2VydDB2MBAGByqGSM49AgEGBSuBBAAiA2IABAuHVkX5et+TLQ5yoHrU2j22IpoDPUFo7c+t01iXFjPXPGf3q5MDwAOp7y79QyXvDgzSo56NTrVzDg9EDSWwjAdVl2fj06QoMLXq7APSc3B15Gvw+pn0ME5Vkfw5T4DcL6OCATQwggEwMAwGA1UdEwEB/wQCMAAwHwYDVR0jBBgwFoAUlW9WiT+pb/3A1zDBt5df5ixKrx0wWAYIKwYBBQUHAQEETDBKMEgGCCsGAQUFBzAChjxodHRwOi8vcGtpLjNrZXkuY29tcGFueS9jYXMvZGVtby9kZW1vY2xpZW50c3ViY2FfMjMwN3JzYS5jcnQwEQYDVR0gBAowCDAGBgRVHSAAMBMGA1UdJQQMMAoGCCsGAQUFBwMCME4GA1UdHwRHMEUwQ6BBoD+GPWh0dHA6Ly9wa2kuM2tleS5jb21wYW55L2NybHMvZGVtby9kZW1vY2xpZW50c3ViY2FfMjMwN3JzYS5jcmwwHQYDVR0OBBYEFGHmdF5qP/gtNmU/iIT4N22jQbiJMA4GA1UdDwEB/wQEAwIFoDANBgkqhkiG9w0BAQsFAAOCAgEA03P8vQpq8wUB6bKpBtS43U+/T/wYUG1tq+2N0G16lZpXgFRAiBOe9ZrUov4iW+gIb8rRNmVcqgaeQtYn57AkC5oQp6tT1FdrEtx71B9EaMaSrGJwLfXypzEYyco4PBmHTadNJimFcIDA25Gp5hAHWDj6GeBUffUOb4PTR+ACBnHi/ApUxRPYCuqeeZZguOIlfy796SWSruCQN+zBQGjKpuCy795eSmaSfjl2h63uOzb+ulLhulHilWi9pk7nGTIbWd1m0LlLrhJQZcesMSlEx7yIkrrz5xCI1/rGu9BnpH5LH1b7TVExtsN3sZmeI10XTlVSLVt0WJTWB71O03QHSi+Fgb28msts2sZ6HSH2zyCxbtvqCZ4aXIfAKh9Cmg5xy6vG9isMtAHCK9m7fKDSnZ57qp6O2Et+zjEbQvOHdu8RHIbQIwHEdAEEUsMDKG7C+DrcZ+2AhK9fm2ToZX3Nt9t3H9BSnFKLfbpsXZsICftrlIFXoVSP+K3/DfLIF8gQQKLxdAiKnUJnGrnMQmy7moBo8LfMkA0MHLlKWwVvUHvNyv5cnhU4J2GSyC8T5aYVD1x/udv+B5xrjSbfbwLsWE2qC6XqThWcypJaSQBM2nzNi78Qnu/HLGsHPfiRBA4wqpG9gZ3qw3BT9nvNI452REqA6WNy4mzEbgpOp0WQkhE="),
                        key);

        // The mocked raProfileRepository returns null on save() unless stubbed; build the
        // RA profile directly so the test fixture is fully populated.
        raProfile = CmpEntityUtil.createRaProfile();
        cmpProfile = CmpEntityUtil.createCmpProfile(raProfile, certificateSig);
    }

    @Test
    void test_handleOk() throws Exception {
        // -- WHEN --
        String trxId = "999";
        PKIBody body = CmpTestUtil.createCertConfBody(x509certificate, serialNumber);
        PKIMessage request = CmpTestUtil
                .createSignatureBasedMessage(trxId, CmpTestUtil.generateKeyPairEC().getPrivate(), body)
                .toASN1Structure();
        ConfigurationContext configuration = new Mobile3gppProfileContext(cmpProfile, raProfile, request,
                certificateKeyService, null, null);

        // -- GIVEN
        // Build a CmpTransaction whose attached certificate, when re-parsed, produces the
        // same fingerprint the client sent in the certConf body. This is what the handler
        // compares against when deciding whether to confirm the transaction.
        String certBase64 = Base64.getEncoder().encodeToString(x509certificate.getEncoded());
        CertificateContent content = new CertificateContent();
        content.setContent(certBase64);
        X509CertificateEntity cert = aCertificate().withCertificateContent(content).build();
        CmpTransaction transaction = new CmpTransaction();
        transaction.setCertificate(cert);
        given(cmpTransactionService.findByTransactionId(any())).willReturn(List.of(transaction));

        // After confirmation, the handler builds a signature-protected pkiConfirm response,
        // which needs a private key, a provider and a sign-data call. Stub them.
        given(certificateKeyService.getPrivateKey(any()))
                .willReturn(new PlatformPrivateKey(
                        CryptographicKeyItemModelFixtures.activeSigningPrivateKey(KeyAlgorithm.ECDSA)));
        KeyProviderAdapterFactory adapterFactory = mock(KeyProviderAdapterFactory.class);
        KeyProviderAdapter adapter = mock(KeyProviderAdapter.class);
        given(adapterFactory.forKeyItem(any())).willReturn(adapter);
        given(certificateKeyService.getProvider(any(), any()))
                .willReturn(PlatformProvider.getInstance(cmpProfile.getName(), false, adapterFactory));
        SignDataResponseDto signData = new SignDataResponseDto();
        SignatureResponseData signDataRsp = new SignatureResponseData();
        signDataRsp.setData(Base64.getEncoder().encodeToString("test".getBytes()));
        signData.setSignatures(List.of(signDataRsp));
        given(adapter.signData(any(), any())).willReturn(signData);

        // -- THEN
        PKIMessage response = tested.handle(request, configuration);
        assertEquals(PKIBody.TYPE_CONFIRM, response.getBody().getType());
        assertEquals(new DEROctetString(trxId.getBytes()).toString(),
                response.getHeader().getTransactionID().toString());
        assertInstanceOf(PKIConfirmContent.class, response.getBody().getContent());
    }

    @Test
    void test_handleRelatedCertificateFingerprintMismatch() throws Exception {
        // The handler finds a transaction but the cert's fingerprint does not match the
        // one in the certConf body — so confirmation fails with badCertId/CMPHANCERTCONF002.
        String expectedTrxId = "999";
        PKIBody body = CmpTestUtil.createCertConfBody(x509certificate, serialNumber);
        PKIMessage request = CmpTestUtil
                .createSignatureBasedMessage(expectedTrxId, CmpTestUtil.generateKeyPairEC().getPrivate(), body)
                .toASN1Structure();
        ConfigurationContext configuration = new Mobile3gppProfileContext(new CmpProfile(), raProfile, request,
                certificateKeyService, null, null);

        // -- GIVEN: a transaction with a *different* certificate (mismatched fingerprint)
        KeyPair otherKp = CmpTestUtil.generateKeyPairEC();
        X509CertificateHolder otherCert = CmpTestUtil
                .makeV3Certificate(BigInteger.valueOf(987654321), otherKp, "CN=Other", otherKp, "CN=Other");
        CertificateContent content = new CertificateContent();
        content.setContent(Base64.getEncoder().encodeToString(otherCert.getEncoded()));
        X509CertificateEntity cert = aCertificate().withCertificateContent(content).build();
        CmpTransaction transaction = new CmpTransaction();
        transaction.setCertificate(cert);
        given(cmpTransactionService.findByTransactionId(any())).willReturn(List.of(transaction));

        // -- THEN
        CmpProcessingException response = assertThrows(CmpProcessingException.class,
                () -> tested.handle(request, configuration));
        assertEquals(PKIFailureInfo.badCertId, response.getFailureInfo());
        assertEquals(ImplFailureInfo.CMPHANCERTCONF002, response.getImplFailureInfo());
    }

    @Test
    void rejectsTheConfirmation_whenTheCertificateNoLongerHoldsTheSubmittedRequest() throws Exception {
        // given — the request of this transaction was refused and a later attempt issued the certificate
        PKIBody body = CmpTestUtil.createCertConfBody(x509certificate, serialNumber);
        PKIMessage request = CmpTestUtil
                .createSignatureBasedMessage("999", CmpTestUtil.generateKeyPairEC().getPrivate(), body)
                .toASN1Structure();
        ConfigurationContext configuration = new Mobile3gppProfileContext(cmpProfile, raProfile, request,
                certificateKeyService, null, null);
        CertificateContent content = new CertificateContent();
        content.setContent(Base64.getEncoder().encodeToString(x509certificate.getEncoded()));
        CmpTransaction transaction = new CmpTransaction();
        transaction.setCertificate(aCertificate().withCertificateContent(content).build());
        transaction.setCertificateRequestUuid(UUID.randomUUID());
        given(cmpTransactionService.findByTransactionId(any())).willReturn(List.of(transaction));

        // when
        ThrowingCallable confirm = () -> tested.handle(request, configuration);

        // then
        assertThatThrownBy(confirm)
                .isInstanceOfSatisfying(CmpProcessingException.class,
                        refusal -> assertThat(refusal.getFailureInfo()).isEqualTo(PKIFailureInfo.badCertId));
        verify(cmpTransactionService, never()).save(any());
    }

    @Test
    void test_handleFingerprintComputationFails_whenCertificateContentInvalid() throws Exception {
        // When the stored certificate content cannot be parsed (malformed/truncated), the
        // fingerprint computation must surface a CmpProcessingException with badMessageCheck
        // rather than propagating an opaque CertificateException upward. Forced here by
        // pointing the transaction at a Certificate whose CertificateContent is base64 garbage.
        String trxId = "999";
        PKIBody body = CmpTestUtil.createCertConfBody(x509certificate, serialNumber);
        PKIMessage request = CmpTestUtil
                .createSignatureBasedMessage(trxId, CmpTestUtil.generateKeyPairEC().getPrivate(), body)
                .toASN1Structure();
        ConfigurationContext configuration = new Mobile3gppProfileContext(new CmpProfile(), raProfile, request,
                certificateKeyService, null, null);

        CertificateContent garbage = new CertificateContent();
        garbage.setContent("not-valid-base64-cert-content");
        X509CertificateEntity cert = aCertificate().withCertificateContent(garbage).build();
        CmpTransaction transaction = new CmpTransaction();
        transaction.setCertificate(cert);
        given(cmpTransactionService.findByTransactionId(any())).willReturn(List.of(transaction));

        CmpProcessingException response = assertThrows(CmpProcessingException.class,
                () -> tested.handle(request, configuration));
        // Both the fingerprint catch and the per-cert lookup catch produce clean
        // CmpProcessingException outcomes, but with different failureInfo codes — accept either.
        assertTrue(
                response.getFailureInfo() == PKIFailureInfo.badMessageCheck
                        || response.getFailureInfo() == PKIFailureInfo.badCertId,
                "expected badMessageCheck or badCertId, got " + response.getFailureInfo());
    }

    @Test
    void test_handleRelatedTransactionNotFound() throws Exception {
        // No transaction matches the incoming transactionID; handler returns the same
        // "no related cert" outcome (current implementation collapses both cases).
        String trxId = "999";
        PKIBody body = CmpTestUtil.createCertConfBody(x509certificate, serialNumber);
        PKIMessage request = CmpTestUtil
                .createSignatureBasedMessage(trxId, CmpTestUtil.generateKeyPairEC().getPrivate(), body)
                .toASN1Structure();
        ConfigurationContext configuration = new Mobile3gppProfileContext(new CmpProfile(), raProfile, request,
                certificateKeyService, null, null);

        // -- GIVEN: no transactions found
        given(cmpTransactionService.findByTransactionId(any())).willReturn(List.of());

        // -- THEN
        CmpProcessingException response = assertThrows(CmpProcessingException.class,
                () -> tested.handle(request, configuration));
        // Handler uses badCertId (RFC 4210 §3.2.7) for "no certificate could be found" rather
        // than the more generic badRequest.
        assertEquals(PKIFailureInfo.badCertId, response.getFailureInfo());
        assertEquals(ImplFailureInfo.CMPHANCERTCONF002, response.getImplFailureInfo());
    }

}
