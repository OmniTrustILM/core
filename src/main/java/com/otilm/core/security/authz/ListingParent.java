package com.otilm.core.security.authz;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.model.auth.ResourceAction;

/**
 * The parent a resource's regular listing narrows its objects by: the parent's resource and the action required on it,
 * and the property of the listed object that holds the parent's UUID.
 */
public record ListingParent(Resource resource, ResourceAction action, String refProperty) {
}
