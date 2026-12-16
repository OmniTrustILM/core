package com.otilm.core.integration.attribute;

import com.otilm.core.attribute.CoreAttributeDefinitions;
import com.otilm.core.attribute.CvcRequestAttributes;
import com.otilm.core.util.BaseSpringBootTest;
import java.lang.reflect.Method;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.springframework.aop.support.AopUtils;
import org.springframework.beans.factory.annotation.Autowired;

import static org.assertj.core.api.Assertions.assertThat;

class CvcRequestAttributesRegistrationITest extends BaseSpringBootTest {

    @Autowired
    private CvcRequestAttributes cvcRequestAttributes;

    @Test
    void offersTheCvcRequestAttributesToTheStartupRegistration_whenTheyAreABeanWithAnnotatedDefinitions() {
        // given
        Class<?> registered = AopUtils.getTargetClass(cvcRequestAttributes);

        // when
        Method[] annotated = Arrays
                .stream(registered.getDeclaredMethods())
                .filter(method -> method.isAnnotationPresent(CoreAttributeDefinitions.class))
                .toArray(Method[]::new);

        // then
        assertThat(annotated).extracting(Method::getName).containsExactly("cvcRequestAttributes");
    }
}
