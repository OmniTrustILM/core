package com.otilm.core.integration.api.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.otilm.api.model.core.oid.OidCategory;
import com.otilm.api.model.core.oid.SystemOid;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.Arrays;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class CustomOidEntrySystemControllerITest extends BaseSpringBootTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void listSystemOidEntries_returnsAllWhenNoCategory() throws Exception {
        mockMvc
                .perform(get("/v1/oids/system"))
                .andExpectAll(status().isOk(), jsonPath("$.length()").value(SystemOid.values().length),
                        jsonPath("$[?(@.oid == '" + SystemOid.COMMON_NAME.getOid() + "')].additionalProperties.code",
                                hasItem(SystemOid.COMMON_NAME.getCode())));
    }

    @Test
    void listSystemOidEntries_bindsCategoryCodeAndFilters() throws Exception {
        long expectedRdnCount = Arrays
                .stream(SystemOid.values())
                .filter(o -> o.getCategory() == OidCategory.RDN_ATTRIBUTE_TYPE)
                .count();
        mockMvc
                .perform(get("/v1/oids/system").param("category", OidCategory.RDN_ATTRIBUTE_TYPE.getCode()))
                .andExpectAll(status().isOk(), jsonPath("$.length()").value((int) expectedRdnCount));
    }

    @Test
    void listSystemOidEntries_blankCategoryReturnsAll() throws Exception {
        mockMvc
                .perform(get("/v1/oids/system").param("category", ""))
                .andExpectAll(status().isOk(), jsonPath("$.length()").value(SystemOid.values().length));
    }

    @Test
    void listSystemOidEntries_rejectsUnknownCategoryCode() throws Exception {
        mockMvc.perform(get("/v1/oids/system").param("category", "notACategory")).andExpect(status().isBadRequest());
    }

    @Test
    void namesTheCategoryAndItsCodes_whenCategoryIsUnknown() throws Exception {
        // given
        var unknownCategory = "notACategory";
        var categoryCodes = Arrays
                .stream(OidCategory.values())
                .map(OidCategory::getCode)
                .collect(Collectors.joining(", "));

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get("/v1/oids/system").param("category", unknownCategory))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
        JsonNode body = ObjectMapperFactory.storage().readTree(response.getContentAsString());
        assertThat(body.path("message").textValue())
                .isEqualTo("Invalid value for parameter 'category'. Allowed values: " + categoryCodes + ".");
    }
}
