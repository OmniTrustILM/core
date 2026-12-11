package com.otilm.core.integration.service;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.raprofile.ActivateAcmeForRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.ActivateCmpForRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.ActivateEstForRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.ActivateScepForRaProfileRequestDto;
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
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.RaProfileExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.builders.AuthorityFixtures;
import java.util.List;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;

import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.otilm.core.util.builders.EstProfileBuilder.anEstProfile;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RaProfileProtocolActivationCertificateTypesITest extends BaseSpringBootTest {

    private static final String CERTIFICATE_TYPES_PATH = "/v3/authorityProvider/authorities/certificateTypes";
    private static final String ORIGIN = "https://ilm.example.com";

    @Autowired
    private RaProfileExternalService raProfileService;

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

    private WireMockServer connectorServer;
    private AuthorityFixtures.Fixture authority;

    @BeforeEach
    void createRaProfileUnderAnAuthorityThatIssuesOnlyCvcs() {
        connectorServer = new WireMockServer(LoopbackWireMock.options());
        connectorServer.start();
        WireMock.configureFor(LoopbackWireMock.HOST, connectorServer.port());
        authority = AuthorityFixtures
                .v3Authority(new AuthorityFixtures.Repos(connectorRepository, functionGroupRepository,
                        connector2FunctionGroupRepository, authorityInstanceReferenceRepository, raProfileRepository,
                        connectorInterfaceRepository), connectorServer);
        connectorServer
                .stubFor(
                        post(urlEqualTo(CERTIFICATE_TYPES_PATH)).willReturn(okJson("[{\"certificateType\":\"CVC\"}]")));
    }

    @AfterEach
    void stopConnector() {
        connectorServer.stop();
    }

    @ParameterizedTest
    @EnumSource(Protocol.class)
    void refusesActivation_whenTheAuthorityOfTheRaProfileIssuesNoX509Certificates(Protocol protocol) {
        // given — the connector of the authority reports CVC as the only type it issues

        // when
        ThrowingCallable activate = () -> activate(protocol);

        // then
        assertThatThrownBy(activate)
                .isInstanceOf(UnsupportedCertificateTypeException.class)
                .hasMessageContaining(authority.raProfile().getName())
                .hasMessageContaining("X.509");
    }

    @ParameterizedTest
    @EnumSource(Protocol.class)
    void activates_whenTheAuthorityOfTheRaProfileIssuesX509AndCvcCertificates(Protocol protocol) throws Exception {
        // given
        connectorServer
                .stubFor(post(urlEqualTo(CERTIFICATE_TYPES_PATH))
                        .willReturn(okJson("[{\"certificateType\":\"X.509\"},{\"certificateType\":\"CVC\"}]")));
        stubNoCertificateAttributes();

        // when
        activateWithoutAttributes(protocol);

        // then
        assertThat(isActivated(protocol)).isTrue();
    }

    @Test
    void throwsNotFound_whenTheAcmeProfileDoesNotExistAndTheAuthorityIssuesNoX509Certificates() {
        // given
        SecuredUUID unknownAcmeProfile = SecuredUUID.fromUUID(UUID.randomUUID());

        // when
        ThrowingCallable activate = () -> raProfileService
                .activateAcmeForRaProfile(authority.authority().getSecuredParentUuid(),
                        authority.raProfile().getSecuredUuid(), unknownAcmeProfile,
                        new ActivateAcmeForRaProfileRequestDto());

        // then
        assertThatThrownBy(activate).isInstanceOf(NotFoundException.class);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void stubNoCertificateAttributes() {
        for (String operation : List.of("issue", "revoke")) {
            connectorServer
                    .stubFor(post(urlEqualTo("/v3/authorityProvider/certificates/" + operation + "/attributes"))
                            .willReturn(okJson("[]")));
            connectorServer
                    .stubFor(
                            post(urlEqualTo("/v3/authorityProvider/certificates/" + operation + "/attributes/validate"))
                                    .willReturn(okJson("true")));
        }
    }

    private boolean isActivated(Protocol protocol) {
        RaProfile raProfile = raProfileRepository.findByUuid(authority.raProfile().getSecuredUuid()).orElseThrow();
        return switch (protocol) {
            case ACME -> raProfile.getAcmeProfile() != null;
            case SCEP -> raProfile.getScepProfile() != null;
            case CMP -> raProfile.getCmpProfile() != null;
            case EST -> raProfile.getEstProfile() != null;
        };
    }

    private enum Protocol {
        ACME,
        SCEP,
        CMP,
        EST
    }

    private void activateWithoutAttributes(Protocol protocol) throws Exception {
        SecuredParentUUID authorityUuid = authority.authority().getSecuredParentUuid();
        SecuredUUID raProfileUuid = authority.raProfile().getSecuredUuid();
        switch (protocol) {
            case ACME -> {
                ActivateAcmeForRaProfileRequestDto request = new ActivateAcmeForRaProfileRequestDto();
                request.setIssueCertificateAttributes(List.of());
                request.setRevokeCertificateAttributes(List.of());
                raProfileService
                        .activateAcmeForRaProfile(authorityUuid, raProfileUuid,
                                acmeProfileRepository.save(new AcmeProfile()).getSecuredUuid(), request);
            }
            case SCEP -> {
                ActivateScepForRaProfileRequestDto request = new ActivateScepForRaProfileRequestDto();
                request.setIssueCertificateAttributes(List.of());
                raProfileService
                        .activateScepForRaProfile(authorityUuid, raProfileUuid,
                                scepProfileRepository.save(new ScepProfile()).getSecuredUuid(), request);
            }
            case CMP -> {
                ActivateCmpForRaProfileRequestDto request = new ActivateCmpForRaProfileRequestDto();
                request.setIssueCertificateAttributes(List.of());
                request.setRevokeCertificateAttributes(List.of());
                raProfileService
                        .activateCmpForRaProfile(authorityUuid, raProfileUuid,
                                cmpProfileRepository.save(new CmpProfile()).getSecuredUuid(), request);
            }
            case EST -> raProfileService
                    .activateEstForRaProfile(authorityUuid, raProfileUuid,
                            estProfileRepository.save(anEstProfile().build()).getUuid(),
                            new ActivateEstForRaProfileRequestDto(), ORIGIN);
        }
    }

    private void activate(Protocol protocol) throws Exception {
        SecuredParentUUID authorityUuid = authority.authority().getSecuredParentUuid();
        SecuredUUID raProfileUuid = authority.raProfile().getSecuredUuid();
        switch (protocol) {
            case ACME -> raProfileService
                    .activateAcmeForRaProfile(authorityUuid, raProfileUuid,
                            acmeProfileRepository.save(new AcmeProfile()).getSecuredUuid(),
                            new ActivateAcmeForRaProfileRequestDto());
            case SCEP -> raProfileService
                    .activateScepForRaProfile(authorityUuid, raProfileUuid,
                            scepProfileRepository.save(new ScepProfile()).getSecuredUuid(),
                            new ActivateScepForRaProfileRequestDto());
            case CMP -> raProfileService
                    .activateCmpForRaProfile(authorityUuid, raProfileUuid,
                            cmpProfileRepository.save(new CmpProfile()).getSecuredUuid(),
                            new ActivateCmpForRaProfileRequestDto());
            case EST -> raProfileService
                    .activateEstForRaProfile(authorityUuid, raProfileUuid,
                            estProfileRepository.save(anEstProfile().build()).getUuid(),
                            new ActivateEstForRaProfileRequestDto(), ORIGIN);
        }
    }
}
