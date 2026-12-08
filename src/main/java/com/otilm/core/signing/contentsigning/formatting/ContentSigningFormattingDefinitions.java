package com.otilm.core.signing.contentsigning.formatting;

import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.DataAttribute;
import java.util.List;
import java.util.stream.Stream;

/**
 * The attribute definitions a content-signing formatter lists for the operations a profile reaches. A signing request
 * may set only the signing request attributes.
 */
public record ContentSigningFormattingDefinitions(List<BaseAttribute> signingProfileAttributes,
        List<DataAttribute> signingRequestAttributes) {

    public ContentSigningFormattingDefinitions {
        signingProfileAttributes = List.copyOf(signingProfileAttributes);
        signingRequestAttributes = List.copyOf(signingRequestAttributes);
    }

    /** Both kinds of attribute, since the operator sets profile values for each. */
    public List<BaseAttribute> all() {
        return Stream
                .<BaseAttribute>concat(signingProfileAttributes.stream(), signingRequestAttributes.stream())
                .toList();
    }
}
