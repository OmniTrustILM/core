package com.otilm.core.service.store;

import com.otilm.api.model.core.auth.Resource;
import java.util.UUID;

/** An insert and the purge of its object must take the same advisory lock, so both build the key here. */
public final class ObjectLockKeys {

    private ObjectLockKeys() {
    }

    public static String comments(Resource resource, UUID objectUuid) {
        return "comment-host:" + resource.getCode() + ":" + objectUuid;
    }

    public static String complianceProfileAssociations(Resource resource, UUID objectUuid) {
        return "compliance-profile-association-object:" + resource.getCode() + ":" + objectUuid;
    }
}
