package com.otilm.core.dao.entity;

import com.otilm.api.model.core.cryptography.key.KeyEvent;
import com.otilm.api.model.core.cryptography.key.KeyEventStatus;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static com.otilm.core.util.builders.CryptographicKeyItemBuilder.aKeyItem;
import static org.assertj.core.api.Assertions.assertThat;

class CryptographicKeyEventHistoryTest {

    @Test
    void holdsWhatHappenedToTheKeyItem_whenBuiltFromAnEvent() {
        // given
        var keyItemUuid = UUID.randomUUID();
        var message = "Signing of data failed";
        Map<String, Object> details = Map.of("exception", "boom");

        // when
        CryptographicKeyEventHistory entry = CryptographicKeyEventHistory
                .of(KeyEvent.SIGN, KeyEventStatus.FAILED, message, details, keyItemUuid);

        // then
        assertThat(entry.getKeyUuid()).isEqualTo(keyItemUuid);
        assertThat(entry.getEvent()).isEqualTo(KeyEvent.SIGN);
        assertThat(entry.getStatus()).isEqualTo(KeyEventStatus.FAILED);
        assertThat(entry.getMessage()).isEqualTo(message);
        assertThat(entry.getAdditionalInformation()).isEqualTo("{\"exception\":\"boom\"}");
    }

    @Test
    void refersToTheKeyItem_whenBuiltFromTheItemItself() {
        // given
        var keyItem = aKeyItem().build();
        keyItem.setUuid(UUID.randomUUID());

        // when
        CryptographicKeyEventHistory entry = CryptographicKeyEventHistory
                .of(KeyEvent.ENABLE, KeyEventStatus.SUCCESS, "Key enabled.", null, keyItem);

        // then
        assertThat(entry.getKey()).isSameAs(keyItem);
        assertThat(entry.getKeyUuid()).isEqualTo(keyItem.getUuid());
    }
}
