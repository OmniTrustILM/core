package com.otilm.core.api;

import com.jayway.jsonpath.JsonPath;
import com.otilm.api.model.core.acme.Problem;
import com.otilm.core.api.acme.AcmeControllerImpl;
import com.otilm.core.service.acme.AcmeExternalService;
import com.otilm.core.util.ApplicationMessageConverters;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.orm.ObjectOptimisticLockingFailureException;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Pins which advice answers a write that lost a race with a concurrent change: the ACME advice for ACME endpoints, the
 * global advice for every other endpoint, both with 409 and a fixed message.
 */
@ExtendWith(MockitoExtension.class)
class OptimisticLockingFailureDispatchTest {

    private static final String ACME_ACCOUNT_PATH = "/v1/protocols/acme/profile/acct/account1";
    private static final String ADMIN_FAILURE_PATH = "/v1/admin/failure";

    @Mock
    private AcmeExternalService acmeService;

    private final FailingAdminController adminController = new FailingAdminController();
    private MockMvc mockMvc;

    @BeforeEach
    void buildMockMvc() {
        AcmeControllerImpl acmeController = new AcmeControllerImpl();
        acmeController.setAcmeService(acmeService);
        // The advices are registered in the order component scanning finds them in the application.
        mockMvc = MockMvcBuilders
                .standaloneSetup(acmeController, adminController)
                .setMessageConverters(ApplicationMessageConverters.get())
                .setControllerAdvice(new AcmeExceptionHandlingAdvice(), new ExceptionHandlingAdvice())
                .build();
    }

    @Test
    void answersConflictProblemWithoutInternalDetail_whenAcmeRequestLosesTheRace() throws Exception {
        // given
        var lostRace = new ObjectOptimisticLockingFailureException("com.otilm.core.dao.entity.acme.AcmeAccount", 42L);
        when(acmeService.updateAccount(anyString(), anyString(), anyString(), any(), anyBoolean())).thenThrow(lostRace);

        // when
        MockHttpServletResponse response = mockMvc
                .perform(post(ACME_ACCOUNT_PATH).contentType("application/jose+json").content("{}"))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.CONFLICT.value());
        assertThat(response.getContentType()).startsWith("application/problem+json");
        assertThat(readField(response, "$.type")).isEqualTo(Problem.SERVER_INTERNAL.getType());
        assertThat(readField(response, "$.detail"))
                .isEqualTo("The resource was changed by another request at the same time; retry");
    }

    @Test
    void answersConflictWithoutInternalDetail_whenAdminRequestLosesTheRace() throws Exception {
        // given
        adminController
                .failWith(
                        new ObjectOptimisticLockingFailureException("com.otilm.core.dao.entity.acme.AcmeAccount", 42L));

        // when
        MockHttpServletResponse response = mockMvc.perform(post(ADMIN_FAILURE_PATH)).andReturn().getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.CONFLICT.value());
        assertThat(readField(response, "$.message")).isEqualTo(ExceptionHandlingAdvice.CONCURRENT_MODIFICATION_MESSAGE);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static String readField(MockHttpServletResponse response, String path) throws Exception {
        return JsonPath.read(response.getContentAsString(), path);
    }

    @RestController
    @RequestMapping("/v1/admin")
    static class FailingAdminController {

        private RuntimeException failure;

        void failWith(RuntimeException failure) {
            this.failure = failure;
        }

        @PostMapping("/failure")
        public void fail() {
            throw failure;
        }
    }
}
