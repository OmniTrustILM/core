package com.otilm.core.integration.api.web;

import com.jayway.jsonpath.JsonPath;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.core.dao.entity.Setting;
import com.otilm.core.dao.repository.SettingRepository;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

@AutoConfigureMockMvc
class SettingControllerUtilsITest extends BaseSpringBootTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private SettingRepository settingRepository;

    @Test
    void ignoresTheUtilsServiceUrl_whenAClientStillSendsIt() throws Exception {
        // given
        var request = """
                {"utils":{"utilsServiceUrl":"not a url","cbomRepositoryUrl":"http://cbom-repository:8080"}}
                """;

        // when
        MvcResult update = mockMvc
                .perform(put("/v1/settings/platform").contentType(MediaType.APPLICATION_JSON).content(request))
                .andReturn();
        MvcResult read = mockMvc.perform(get("/v1/settings/platform")).andReturn();

        // then
        assertThat(update.getResponse().getStatus()).isEqualTo(200);
        assertThat(read.getResponse().getStatus()).isEqualTo(200);
        Map<String, Object> utils = JsonPath.read(read.getResponse().getContentAsString(), "$.utils");
        assertThat(utils)
                .containsEntry("cbomRepositoryUrl", "http://cbom-repository:8080")
                .doesNotContainKey("utilsServiceUrl");
        assertThat(settingRepository.findBySection(SettingsSection.PLATFORM))
                .extracting(Setting::getName)
                .contains("cbomRepositoryUrl")
                .doesNotContain("utilsServiceUrl");
    }
}
