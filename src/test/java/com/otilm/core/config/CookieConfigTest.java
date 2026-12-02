package com.otilm.core.config;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.session.web.http.CookieSerializer.CookieValue;

class CookieConfigTest {

    @Test
    void sessionCookieIsSameSiteLax() {
        MockHttpServletResponse response = new MockHttpServletResponse();

        new CookieConfig()
                .cookieSerializer()
                .writeCookieValue(new CookieValue(new MockHttpServletRequest(), response, "session"));

        String setCookie = response.getHeader("Set-Cookie");
        Assertions.assertNotNull(setCookie);
        Assertions.assertTrue(setCookie.startsWith(CookieConfig.COOKIE_NAME + "="), setCookie);
        Assertions.assertTrue(setCookie.contains("SameSite=Lax"), setCookie);
    }
}
