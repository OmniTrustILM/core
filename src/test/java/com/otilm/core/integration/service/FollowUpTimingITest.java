package com.otilm.core.integration.service;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.approval.ApprovalStatusEnum;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.oid.CustomOidEntryRequestDto;
import com.otilm.api.model.core.oid.CustomOidEntryUpdateRequestDto;
import com.otilm.api.model.core.oid.OidCategory;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.settings.BrandingSettingsUpdateDto;
import com.otilm.api.model.core.settings.PlatformSettingsDto;
import com.otilm.api.model.core.settings.PlatformSettingsUpdateDto;
import com.otilm.api.model.core.settings.SettingsDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.api.model.core.settings.SigningSettingsDto;
import com.otilm.api.model.core.settings.authentication.AuthenticationSettingsDto;
import com.otilm.api.model.core.settings.authentication.AuthenticationSettingsUpdateDto;
import com.otilm.core.dao.entity.Approval;
import com.otilm.core.dao.entity.ApprovalProfile;
import com.otilm.core.dao.repository.ApprovalRepository;
import com.otilm.core.messaging.jms.producers.ActionProducer;
import com.otilm.core.messaging.jms.producers.EventProducer;
import com.otilm.core.messaging.model.EventMessage;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.oid.OidHandler;
import com.otilm.core.oid.OidRecord;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.ApprovalExternalService;
import com.otilm.core.service.ApprovalInternalService;
import com.otilm.core.service.ApprovalProfileData;
import com.otilm.core.service.ApprovalProfileExternalService;
import com.otilm.core.service.BrandingExternalService;
import com.otilm.core.service.CustomOidEntryExternalService;
import com.otilm.core.service.SettingExternalService;
import com.otilm.core.settings.SettingsCache;
import com.otilm.core.util.mockbeans.ProducerMocks;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.BiConsumer;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.filter.annotation.TypeExcludeFilters;
import org.springframework.context.annotation.Import;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/** Checks when the services' follow-up runs if a caller's transaction spans the service call. */
@Import(ProducerMocks.class)
@TypeExcludeFilters(ProducerMocks.MockedProducersTypeExcludeFilter.class)
class FollowUpTimingITest extends ApprovalProfileData {

    @Autowired
    private PlatformTransactionManager transactionManager;

    private final Map<SettingsSection, SettingsDto> cachedSettings = new EnumMap<>(SettingsSection.class);
    private TransactionTemplate transaction;

    @BeforeEach
    void createTransactionTemplate() {
        transaction = new TransactionTemplate(transactionManager);
    }

    /** The settings cache is static state that outlives the rows. */
    @BeforeEach
    void rememberCachedSettings() {
        for (SettingsSection section : List.of(SettingsSection.PLATFORM, SettingsSection.AUTHENTICATION)) {
            cachedSettings.put(section, SettingsCache.getSettings(section));
        }
    }

    @AfterEach
    void restoreCachedSettings() {
        cachedSettings.forEach(new SettingsCache()::cacheSettings);
    }

    // ── Approvals ─────────────────────────────────────────────────────────────

    @Nested
    class Approvals {

        @Autowired
        private ApprovalExternalService approvalService;

        @Autowired
        private ApprovalInternalService approvalInternalService;

        @Autowired
        private ApprovalProfileExternalService approvalProfileService;

        @Autowired
        private ApprovalRepository approvalRepository;

        @Autowired
        private ActionProducer actionProducer;

        @Autowired
        private EventProducer eventProducer;

        private ApprovalProfile profile;

        @BeforeEach
        void createProfile() throws NotFoundException, AlreadyExistException {
            profile = approvalProfileService.createApprovalProfile(approvalProfileRequestDto);
        }

        @Test
        void announcesTheRequestOnce_whenTheTransactionCommits() {
            // given — an approval profile

            // when
            transaction.executeWithoutResult(status -> {
                createApproval();
                verifyNoInteractions(eventProducer);
            });

            // then
            verify(eventProducer, times(1)).produceMessage(event(ResourceEvent.APPROVAL_REQUESTED));
        }

        @Test
        void announcesNoRequest_whenTheTransactionRollsBack() {
            // given — an approval profile

            // when
            transaction.executeWithoutResult(status -> {
                createApproval();
                status.setRollbackOnly();
            });

            // then
            verifyNoInteractions(eventProducer);
        }

        @Test
        void queuesTheActionAndAnnouncesTheClosingOnce_whenTheTransactionCommits() {
            // given
            Approval approval = createApproval();
            reset(eventProducer);

            // when
            transaction.executeWithoutResult(status -> {
                reject(approval);
                verifyNoInteractions(actionProducer, eventProducer);
            });

            // then
            verify(actionProducer, times(1)).produceMessage(any());
            verify(eventProducer, times(1)).produceMessage(event(ResourceEvent.APPROVAL_CLOSED));
        }

        @Test
        void queuesAndAnnouncesNothing_whenTheTransactionRollsBack() {
            // given
            Approval approval = createApproval();
            reset(eventProducer);

            // when
            transaction.executeWithoutResult(status -> {
                reject(approval);
                status.setRollbackOnly();
            });

            // then
            verifyNoInteractions(actionProducer, eventProducer);
        }

        @Test
        void reachesTheCallerAndStillAnnouncesTheClosing_whenTheActionCannotBeQueued() {
            // given
            Approval approval = createApproval();
            var brokerDown = new IllegalStateException("broker down");
            doThrow(brokerDown).when(actionProducer).produceMessage(any());

            // when
            ThrowingCallable reject = () -> reject(approval);

            // then
            assertThatThrownBy(reject).isSameAs(brokerDown);
            assertThat(
                    approvalRepository.findByUuid(SecuredUUID.fromUUID(approval.getUuid())).orElseThrow().getStatus())
                    .isEqualTo(ApprovalStatusEnum.REJECTED);
            verify(eventProducer).produceMessage(event(ResourceEvent.APPROVAL_CLOSED));
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private Approval createApproval() {
            try {
                return approvalInternalService
                        .createApproval(profile.getTheLatestApprovalProfileVersion(), Resource.CERTIFICATE,
                                ResourceAction.CREATE, UUID.randomUUID(), UUID.randomUUID(), null);
            } catch (NotFoundException e) {
                throw new IllegalStateException(e);
            }
        }

        private void reject(Approval approval) {
            try {
                approvalService.rejectApproval(approval.getUuid().toString());
            } catch (NotFoundException e) {
                throw new IllegalStateException(e);
            }
        }

        private static EventMessage event(ResourceEvent expected) {
            return argThat(message -> message != null && message.getEvent() == expected);
        }
    }

    // ── PlatformSettings ──────────────────────────────────────────────────────

    @Nested
    class PlatformSettings {

        private static final int UPDATED_LIMIT = SigningSettingsDto.DEFAULT_MAX_ITEMS_PER_REQUEST + 1;

        private static final String UPDATED_COLOR = "#0073CF";

        @Autowired
        private SettingExternalService settingService;

        @Autowired
        private BrandingExternalService brandingService;

        @Test
        void refreshesTheCache_whenTheTransactionCommits() {
            // given — the cache holds the default limit

            // when
            transaction.executeWithoutResult(status -> {
                updateLimit();
                assertThat(cachedLimit()).isEqualTo(SigningSettingsDto.DEFAULT_MAX_ITEMS_PER_REQUEST);
            });

            // then
            assertThat(cachedLimit()).isEqualTo(UPDATED_LIMIT);
        }

        @Test
        void keepsTheCache_whenTheTransactionRollsBack() {
            // given — the cache holds the default limit

            // when
            transaction.executeWithoutResult(status -> {
                updateLimit();
                status.setRollbackOnly();
            });

            // then
            assertThat(cachedLimit()).isEqualTo(SigningSettingsDto.DEFAULT_MAX_ITEMS_PER_REQUEST);
        }

        @Test
        void refreshesThePublicBranding_whenTheTransactionCommits() {
            // given
            String before = brandingService.getPublicBranding().getPrimaryColor();

            // when
            transaction.executeWithoutResult(status -> {
                updateBranding();
                assertThat(brandingService.getPublicBranding().getPrimaryColor()).isEqualTo(before);
            });

            // then
            assertThat(brandingService.getPublicBranding().getPrimaryColor()).isEqualTo(UPDATED_COLOR);
        }

        @Test
        void keepsThePublicBranding_whenTheTransactionRollsBack() {
            // given
            String before = brandingService.getPublicBranding().getPrimaryColor();

            // when
            transaction.executeWithoutResult(status -> {
                updateBranding();
                status.setRollbackOnly();
            });

            // then
            assertThat(brandingService.getPublicBranding().getPrimaryColor()).isEqualTo(before);
        }

        @Test
        void refreshesTheAuthenticationSettings_whenTheTransactionCommits() {
            // given
            boolean before = localhostUserDisabled();

            // when
            transaction.executeWithoutResult(status -> {
                updateLocalhostUser(!before);
                assertThat(localhostUserDisabled()).isEqualTo(before);
            });

            // then
            assertThat(localhostUserDisabled()).isEqualTo(!before);
        }

        @Test
        void keepsTheAuthenticationSettings_whenTheTransactionRollsBack() {
            // given
            boolean before = localhostUserDisabled();

            // when
            transaction.executeWithoutResult(status -> {
                updateLocalhostUser(!before);
                status.setRollbackOnly();
            });

            // then
            assertThat(localhostUserDisabled()).isEqualTo(before);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private void updateBranding() {
            BrandingSettingsUpdateDto branding = new BrandingSettingsUpdateDto();
            branding.setPrimaryColor(UPDATED_COLOR);
            settingService.updateBrandingSettings(branding);
        }

        private void updateLocalhostUser(boolean disabled) {
            AuthenticationSettingsUpdateDto update = new AuthenticationSettingsUpdateDto();
            update.setDisableLocalhostUser(disabled);
            update.setOAuth2Providers(List.of());
            settingService.updateAuthenticationSettings(update);
        }

        private static boolean localhostUserDisabled() {
            AuthenticationSettingsDto cached = SettingsCache.getSettings(SettingsSection.AUTHENTICATION);
            return cached.isDisableLocalhostUser();
        }

        private void updateLimit() {
            SigningSettingsDto signing = new SigningSettingsDto();
            signing.setMaxItemsPerRequest(UPDATED_LIMIT);
            PlatformSettingsUpdateDto update = new PlatformSettingsUpdateDto();
            update.setSigning(signing);
            settingService.updatePlatformSettings(update);
        }

        private static Integer cachedLimit() {
            PlatformSettingsDto cached = SettingsCache.getSettings(SettingsSection.PLATFORM);
            return cached.getSigning().getMaxItemsPerRequest();
        }
    }

    // ── CustomOids ────────────────────────────────────────────────────────────

    @Nested
    class CustomOids {

        private static final String OID = "1.2.3.4.99";
        private static final String DISPLAY_NAME = "display name";

        @Autowired
        private CustomOidEntryExternalService customOidEntryService;

        /** The registry is static state that outlives the row. */
        @AfterEach
        void removeTheEntryFromTheRegistry() {
            OidHandler.removeCachedOid(OidCategory.GENERIC, OID);
        }

        @Test
        void publishesTheEntry_whenTheTransactionCommits() {
            // given — the registry does not know the OID

            // when
            transaction.executeWithoutResult(status -> {
                createEntry();
                assertThat(OidHandler.getOidCache(OidCategory.GENERIC)).doesNotContainKey(OID);
            });

            // then
            assertThat(OidHandler.getOidCache(OidCategory.GENERIC)).containsKey(OID);
        }

        @Test
        void publishesNoEntry_whenTheTransactionRollsBack() {
            // given — the registry does not know the OID

            // when
            transaction.executeWithoutResult(status -> {
                createEntry();
                status.setRollbackOnly();
            });

            // then
            assertThat(OidHandler.getOidCache(OidCategory.GENERIC)).doesNotContainKey(OID);
        }

        @ParameterizedTest
        @MethodSource("changes")
        void keepsTheEntryUntilTheCommit_whenItIsChanged(BiConsumer<CustomOidEntryExternalService, String> change,
                String displayNameAfterwards) {
            // given
            createEntry();

            // when
            transaction.executeWithoutResult(status -> {
                change.accept(customOidEntryService, OID);
                assertThat(registeredDisplayName()).isEqualTo(DISPLAY_NAME);
            });

            // then
            assertThat(registeredDisplayName()).isEqualTo(displayNameAfterwards);
        }

        @ParameterizedTest
        @MethodSource("changes")
        void keepsTheEntry_whenItsChangeRollsBack(BiConsumer<CustomOidEntryExternalService, String> change) {
            // given
            createEntry();

            // when
            transaction.executeWithoutResult(status -> {
                change.accept(customOidEntryService, OID);
                status.setRollbackOnly();
            });

            // then
            assertThat(registeredDisplayName()).isEqualTo(DISPLAY_NAME);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static Stream<Arguments> changes() {
            BiConsumer<CustomOidEntryExternalService, String> edit = CustomOids::edit;
            BiConsumer<CustomOidEntryExternalService, String> delete = CustomOids::delete;
            BiConsumer<CustomOidEntryExternalService, String> bulkDelete = (service, oid) -> service
                    .bulkDeleteCustomOidEntry(List.of(oid));
            return Stream
                    .of(arguments(named("edit", edit), "edited"), arguments(named("delete", delete), null),
                            arguments(named("bulk delete", bulkDelete), null));
        }

        private static void edit(CustomOidEntryExternalService service, String oid) {
            CustomOidEntryUpdateRequestDto update = new CustomOidEntryUpdateRequestDto();
            update.setDisplayName("edited");
            try {
                service.editCustomOidEntry(oid, update);
            } catch (NotFoundException e) {
                throw new IllegalStateException(e);
            }
        }

        private static void delete(CustomOidEntryExternalService service, String oid) {
            try {
                service.deleteCustomOidEntry(oid);
            } catch (NotFoundException e) {
                throw new IllegalStateException(e);
            }
        }

        private static String registeredDisplayName() {
            OidRecord registered = OidHandler.getOidCache(OidCategory.GENERIC).get(OID);
            return registered == null ? null : registered.displayName();
        }

        private void createEntry() {
            CustomOidEntryRequestDto request = new CustomOidEntryRequestDto();
            request.setOid(OID);
            request.setCategory(OidCategory.GENERIC);
            request.setDescription("description");
            request.setDisplayName(DISPLAY_NAME);
            customOidEntryService.createCustomOidEntry(request);
        }
    }
}
