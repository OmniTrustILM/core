package com.otilm.core.messaging.model;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.model.auth.ResourceAction;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ActionMessageTest {

    @Test
    void leavesOutTheData_whenRenderedAsString() {
        // given
        var resourceUuid = UUID.randomUUID();
        var secretPayload = "secret-payload";
        var actionMessage = new ActionMessage();
        actionMessage.setResource(Resource.SECRET);
        actionMessage.setResourceAction(ResourceAction.CREATE);
        actionMessage.setResourceUuid(resourceUuid);
        actionMessage.setData(Map.of("encryptedContent", secretPayload));

        // when
        String rendered = actionMessage.toString();

        // then
        assertThat(rendered).contains(resourceUuid.toString()).doesNotContain(secretPayload);
    }
}
