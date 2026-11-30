package com.otilm.core.container;

import com.otilm.api.model.client.inspection.InspectedEntryKind;
import com.otilm.core.certificate.type.ParsedRequest;

/**
 * A certificate request of a type other than X.509, which is the whole file and was read by the handler of its type.
 *
 * @param reference the lowercase hex SHA-256 of the request as its type encodes it
 * @param request the request as its handler read it
 */
public record TypedRequestEntry(String reference, ParsedRequest request) implements ContainerEntry {

    @Override
    public InspectedEntryKind kind() {
        return InspectedEntryKind.SIGNING_REQUEST;
    }
}
