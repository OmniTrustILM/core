package com.otilm.core.service.protocol;

import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.core.protocol.ProtocolCertificateAssociationsRequestDto;
import com.otilm.core.dao.entity.ProtocolCertificateAssociations;
import java.util.ArrayList;
import java.util.List;
import java.util.function.UnaryOperator;

/** An edit of the associations a protocol profile gives the certificates issued through it. */
public final class ProtocolCertificateAssociationEdit {

    private ProtocolCertificateAssociationEdit() {
    }

    /**
     * Replaces the stored associations with the requested ones. Custom attributes the caller may not read are never
     * part of a request, so they stay as stored.
     *
     * @param unreadable picks, out of stored custom attributes, those the caller may not read
     * @return the associations to save, or null when nothing is requested and nothing stored has to stay
     */
    public static ProtocolCertificateAssociations apply(ProtocolCertificateAssociations stored,
            ProtocolCertificateAssociationsRequestDto requested, UnaryOperator<List<RequestAttribute>> unreadable) {
        List<RequestAttribute> hiddenAttributes = unreadable
                .apply(stored == null ? null : stored.getCustomAttributes());
        boolean nothingRequested = requested == null || requested.isEmpty();
        if (nothingRequested && hiddenAttributes.isEmpty()) {
            return null;
        }
        List<RequestAttribute> customAttributes = new ArrayList<>();
        if (!nothingRequested && requested.getCustomAttributes() != null) {
            customAttributes.addAll(requested.getCustomAttributes());
        }
        customAttributes.addAll(hiddenAttributes);

        ProtocolCertificateAssociations associations = stored == null ? new ProtocolCertificateAssociations() : stored;
        associations.setOwnerUuid(nothingRequested ? null : requested.getOwnerUuid());
        associations.setGroupUuids(nothingRequested ? null : requested.getGroupUuids());
        associations.setCustomAttributes(customAttributes);
        return associations;
    }
}
