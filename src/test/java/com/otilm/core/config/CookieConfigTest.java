package com.otilm.core.config;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.session.web.http.CookieSerializer.CookieValue;

import static org.assertj.core.api.Assertions.assertThat;

class CookieConfigTest {

    @Test
    void writesSessionCookieWithSameSiteLax() {
        // given
        var response = new MockHttpServletResponse();
        var sessionCookie = new CookieValue(new MockHttpServletRequest(), response, "session");

        // when
        new CookieConfig().cookieSerializer().writeCookieValue(sessionCookie);

        // then
        String setCookie = response.getHeader("Set-Cookie");
        assertThat(setCookie).startsWith(CookieConfig.COOKIE_NAME + "=").contains("SameSite=Lax");
    }
}
