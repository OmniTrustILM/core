package com.otilm.core.service.store;

import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.core.service.store.AttributeWriteSet.PreparedContent;
import com.otilm.core.service.store.AttributeWriteSet.PreparedValue;
import com.otilm.core.service.store.AttributeWriteSet.StorageFormat;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class AttributeWriteSetTest {

    @Test
    void hidesTheValues_whenPrinted() {
        // given
        String plaintext = "s3cret";
        String ciphertext = "c1pher";
        PreparedValue value = new PreparedValue(new StringAttributeContentV3(plaintext), ciphertext);
        StorageFormat state = new StorageFormat(3, AttributeContentType.STRING, true);
        PreparedContent content = new PreparedContent(UUID.randomUUID(), "pin", state, List.of(value));
        AttributeWriteSet writeSet = new AttributeWriteSet(new AttributeContentScope.Nothing(), List.of(content));

        // when
        String printed = writeSet.toString();

        // then
        assertThat(printed).contains("pin").doesNotContain(plaintext, ciphertext);
    }
}
