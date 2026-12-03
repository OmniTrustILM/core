package com.otilm.core.security.authz;

import lombok.Data;

@Data
public class SecurityFilter {
    private SecurityResourceFilter resourceFilter;

    private SecurityResourceFilter parentResourceFilter;

    private SecurityResourceFilter groupMembersFilter;

    private String parentRefProperty;

    public static SecurityFilter create() {
        return new SecurityFilter();
    }

    /** Whether the filter hides no object, so values read across every row disclose nothing it would hide. */
    public boolean allowsEveryObject() {
        return resourceFilter != null && resourceFilter.allowsEveryObject()
                && (parentResourceFilter == null || parentResourceFilter.allowsEveryObject());
    }

}
