package com.otilm.core.integration.service;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.otilm.api.model.client.raprofile.EditRaProfileRequestDto;
import com.otilm.core.certificate.type.UnsupportedCertificateTypeException;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.entity.cmp.CmpProfile;
import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.dao.repository.AcmeProfileRepository;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.Connector2FunctionGroupRepository;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.FunctionGroupRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.cmp.CmpProfileRepository;
import com.otilm.core.dao.repository.est.EstProfileRepository;
import com.otilm.core.dao.repository.scep.ScepProfileRepository;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.AcmeProfileExternalService;
import com.otilm.core.service.CmpProfileExternalService;
import com.otilm.core.service.EstProfileExternalService;
import com.otilm.core.service.RaProfileExternalService;
import com.otilm.core.service.ScepProfileExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.WireMockResponseGate;
import com.otilm.core.util.builders.AuthorityFixtures;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.concurrent.DelegatingSecurityContextExecutorService;

import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.otilm.core.util.builders.EstProfileBuilder.anEstProfile;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ProtocolRaProfileCertificateTypesITest extends BaseSpringBootTest {

    private static final String CERTIFICATE_TYPES_PATH = "/v3/authorityProvider/authorities/certificateTypes";
    private static final String EDITED_DESCRIPTION = "edited description";
    private static final String ORIGINAL_DESCRIPTION = "original description";
    private static final String RA_PROFILE_ATTRIBUTES_PATH = "/v3/authorityProvider/authorities/raProfile/attributes";

    @Autowired
    private RaProfileExternalService raProfileService;

    @Autowired
    private AcmeProfileExternalService acmeProfileService;

    @Autowired
    private ScepProfileExternalService scepProfileService;

    @Autowired
    private CmpProfileExternalService cmpProfileService;

    @Autowired
    private EstProfileExternalService estProfileService;

    @Autowired
    private ConnectorRepository connectorRepository;

    @Autowired
    private FunctionGroupRepository functionGroupRepository;

    @Autowired
    private Connector2FunctionGroupRepository connector2FunctionGroupRepository;

    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;

    @Autowired
    private RaProfileRepository raProfileRepository;

    @Autowired
    private ConnectorInterfaceRepository connectorInterfaceRepository;

    @Autowired
    private AcmeProfileRepository acmeProfileRepository;

    @Autowired
    private ScepProfileRepository scepProfileRepository;

    @Autowired
    private CmpProfileRepository cmpProfileRepository;

    @Autowired
    private EstProfileRepository estProfileRepository;

    private final WireMockResponseGate responseGate = new WireMockResponseGate();
    private WireMockServer connectorServer;
    private WireMockServer otherConnectorServer;
    private AuthorityFixtures.Fixture authority;

    @BeforeEach
    void createRaProfileUnderAnAuthorityThatIssuesX509AndCvcs() {
        connectorServer = LoopbackWireMock.start(responseGate);
        WireMock.configureFor(LoopbackWireMock.HOST, connectorServer.port());
        authority = AuthorityFixtures.v3Authority(repos(), connectorServer);
        authority.raProfile().setDescription(ORIGINAL_DESCRIPTION);
        raProfileRepository.save(authority.raProfile());
        connectorServer.stubFor(post(urlEqualTo(RA_PROFILE_ATTRIBUTES_PATH)).willReturn(okJson("[]")));
        stubIssuedTypes("X.509", "CVC");
    }

    @AfterEach
    void stopConnector() {
        connectorServer.stop();
        if (otherConnectorServer != null) {
            otherConnectorServer.stop();
        }
    }

    @ParameterizedTest
    @EnumSource(Protocol.class)
    void refusesTheDefault_whenTheAuthorityOfTheRaProfileIssuesNoX509Certificates(Protocol protocol) {
        // given
        UUID profileUuid = createProtocolProfile(protocol);
        stubIssuedTypes("CVC");

        // when
        ThrowingCallable assign = () -> assignDefault(protocol, profileUuid);

        // then
        assertThatThrownBy(assign)
                .isInstanceOf(UnsupportedCertificateTypeException.class)
                .hasMessageContaining(authority.raProfile().getName())
                .hasMessageContaining("X.509");
        assertThat(readDefaultRaProfile(protocol, profileUuid)).isNull();
    }

    @ParameterizedTest
    @EnumSource(Protocol.class)
    void assignsTheDefault_whenTheAuthorityOfTheRaProfileIssuesX509Certificates(Protocol protocol) throws Exception {
        // given
        UUID profileUuid = createProtocolProfile(protocol);

        // when
        assignDefault(protocol, profileUuid);

        // then
        assertThat(readDefaultRaProfile(protocol, profileUuid)).isEqualTo(authority.raProfile().getUuid());
    }

    @ParameterizedTest
    @EnumSource(Protocol.class)
    void refusesTheEdit_whenTheRaProfileIsActivatedForTheProtocolAndTheAuthorityNoLongerIssuesX509(Protocol protocol) {
        // given
        activate(protocol);
        stubIssuedTypes("CVC");

        // when
        ThrowingCallable edit = this::editTheDescription;

        // then
        assertThatThrownBy(edit).isInstanceOf(UnsupportedCertificateTypeException.class).hasMessageContaining("X.509");
        assertThat(readDescription()).isEqualTo(ORIGINAL_DESCRIPTION);
    }

    @ParameterizedTest
    @EnumSource(Protocol.class)
    void refusesTheEdit_whenTheRaProfileIsTheDefaultOfTheProtocolProfileAndTheAuthorityNoLongerIssuesX509(
            Protocol protocol) {
        // given
        makeDefault(protocol);
        stubIssuedTypes("CVC");

        // when
        ThrowingCallable edit = this::editTheDescription;

        // then
        assertThatThrownBy(edit).isInstanceOf(UnsupportedCertificateTypeException.class);
        assertThat(readDescription()).isEqualTo(ORIGINAL_DESCRIPTION);
    }

    @Test
    void refusesTheEdit_whenEstIsActivatedWhileTheEditWaitsForTheConnector() throws Exception {
        // given
        stubIssuedTypes("CVC");
        CountDownLatch release = responseGate.hold();

        try (ExecutorService editor = new DelegatingSecurityContextExecutorService(
                Executors.newSingleThreadExecutor())) {
            Future<?> edit = editor.submit(() -> {
                editTheDescription();
                return null;
            });
            responseGate.awaitHeld();
            activate(Protocol.EST);
            release.countDown();

            // when
            ThrowingCallable awaitEdit = () -> edit.get(10, TimeUnit.SECONDS);

            // then
            assertThatThrownBy(awaitEdit)
                    .isInstanceOfSatisfying(ExecutionException.class, thrown -> assertThat(thrown.getCause())
                            .isInstanceOf(UnsupportedCertificateTypeException.class));
        }
        assertThat(readDescription()).isEqualTo(ORIGINAL_DESCRIPTION);
    }

    @Test
    void refusesTheEditToAnotherAuthority_whenOnlyTheAuthorityItMovesToIssuesNoX509() {
        // given
        activate(Protocol.ACME);
        otherConnectorServer = new WireMockServer(LoopbackWireMock.options());
        otherConnectorServer.start();
        AuthorityFixtures.Fixture other = AuthorityFixtures.v3Authority(repos(), otherConnectorServer);
        otherConnectorServer.stubFor(post(urlEqualTo(RA_PROFILE_ATTRIBUTES_PATH)).willReturn(okJson("[]")));
        otherConnectorServer
                .stubFor(
                        post(urlEqualTo(CERTIFICATE_TYPES_PATH)).willReturn(okJson("[{\"certificateType\":\"CVC\"}]")));

        // when
        ThrowingCallable move = () -> editTheDescriptionUnder(other);

        // then
        assertThatThrownBy(move).isInstanceOf(UnsupportedCertificateTypeException.class);
        RaProfile stored = raProfileRepository.findByUuid(authority.raProfile().getSecuredUuid()).orElseThrow();
        assertThat(stored.getAuthorityInstanceReferenceUuid()).isEqualTo(authority.authority().getUuid());
        assertThat(stored.getDescription()).isEqualTo(ORIGINAL_DESCRIPTION);
    }

    @Test
    void editsTheRaProfile_whenNoProtocolUsesItAndTheAuthorityIssuesOnlyCvcs() throws Exception {
        // given
        stubIssuedTypes("CVC");

        // when
        editTheDescription();

        // then
        assertThat(
                raProfileRepository.findByUuid(authority.raProfile().getSecuredUuid()).orElseThrow().getDescription())
                .isEqualTo(EDITED_DESCRIPTION);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private enum Protocol {
        ACME,
        SCEP,
        CMP,
        EST
    }

    private void stubIssuedTypes(String... certificateTypes) {
        String body = Stream
                .of(certificateTypes)
                .map(type -> "{\"certificateType\":\"%s\"}".formatted(type))
                .collect(Collectors.joining(",", "[", "]"));
        connectorServer.stubFor(post(urlEqualTo(CERTIFICATE_TYPES_PATH)).willReturn(okJson(body)));
    }

    private void editTheDescription() throws Exception {
        editTheDescriptionUnder(authority);
    }

    private void editTheDescriptionUnder(AuthorityFixtures.Fixture target) throws Exception {
        EditRaProfileRequestDto request = new EditRaProfileRequestDto();
        request.setDescription(EDITED_DESCRIPTION);
        request.setAttributes(List.of());
        raProfileService
                .editRaProfile(target.authority().getSecuredParentUuid(), authority.raProfile().getSecuredUuid(),
                        request);
    }

    private void activate(Protocol protocol) {
        RaProfile raProfile = authority.raProfile();
        switch (protocol) {
            case ACME -> raProfile.setAcmeProfile(acmeProfileRepository.save(new AcmeProfile()));
            case SCEP -> raProfile.setScepProfile(scepProfileRepository.save(new ScepProfile()));
            case CMP -> raProfile.setCmpProfile(cmpProfileRepository.save(new CmpProfile()));
            case EST -> raProfile.setEstProfile(estProfileRepository.save(anEstProfile().build()));
        }
        raProfileRepository.save(raProfile);
    }

    private void makeDefault(Protocol protocol) {
        RaProfile raProfile = authority.raProfile();
        switch (protocol) {
            case ACME -> {
                AcmeProfile profile = new AcmeProfile();
                profile.setRaProfile(raProfile);
                acmeProfileRepository.save(profile);
            }
            case SCEP -> {
                ScepProfile profile = new ScepProfile();
                profile.setRaProfile(raProfile);
                scepProfileRepository.save(profile);
            }
            case CMP -> {
                CmpProfile profile = new CmpProfile();
                profile.setRaProfile(raProfile);
                cmpProfileRepository.save(profile);
            }
            case EST -> estProfileRepository.save(anEstProfile().withRaProfile(raProfile).build());
        }
    }

    private String readDescription() {
        return raProfileRepository.findByUuid(authority.raProfile().getSecuredUuid()).orElseThrow().getDescription();
    }

    private AuthorityFixtures.Repos repos() {
        return new AuthorityFixtures.Repos(connectorRepository, functionGroupRepository,
                connector2FunctionGroupRepository, authorityInstanceReferenceRepository, raProfileRepository,
                connectorInterfaceRepository);
    }

    private UUID createProtocolProfile(Protocol protocol) {
        return switch (protocol) {
            case ACME -> acmeProfileRepository.save(new AcmeProfile()).getUuid();
            case SCEP -> scepProfileRepository.save(new ScepProfile()).getUuid();
            case CMP -> cmpProfileRepository.save(new CmpProfile()).getUuid();
            case EST -> estProfileRepository.save(anEstProfile().build()).getUuid();
        };
    }

    private void assignDefault(Protocol protocol, UUID profileUuid) throws Exception {
        SecuredUUID securedProfileUuid = SecuredUUID.fromUUID(profileUuid);
        UUID raProfileUuid = authority.raProfile().getUuid();
        switch (protocol) {
            case ACME -> acmeProfileService.updateRaProfile(securedProfileUuid, raProfileUuid.toString());
            case SCEP -> scepProfileService.updateRaProfile(securedProfileUuid, raProfileUuid.toString());
            case CMP -> cmpProfileService.updateRaProfile(securedProfileUuid, raProfileUuid.toString());
            case EST -> estProfileService.updateRaProfile(securedProfileUuid, raProfileUuid);
        }
    }

    private UUID readDefaultRaProfile(Protocol protocol, UUID profileUuid) {
        RaProfile raProfile = switch (protocol) {
            case ACME ->
                acmeProfileRepository.findByUuid(SecuredUUID.fromUUID(profileUuid)).orElseThrow().getRaProfile();
            case SCEP ->
                scepProfileRepository.findByUuid(SecuredUUID.fromUUID(profileUuid)).orElseThrow().getRaProfile();
            case CMP -> cmpProfileRepository.findByUuid(SecuredUUID.fromUUID(profileUuid)).orElseThrow().getRaProfile();
            case EST -> estProfileRepository.findById(profileUuid).orElseThrow().getRaProfile();
        };
        return raProfile == null ? null : raProfile.getUuid();
    }
}
