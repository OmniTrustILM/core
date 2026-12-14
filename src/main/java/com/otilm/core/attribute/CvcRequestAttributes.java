package com.otilm.core.attribute;

import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.constraint.BaseAttributeConstraint;
import com.otilm.api.model.common.attribute.common.constraint.RegexpAttributeConstraint;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.properties.DataAttributeProperties;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import java.util.List;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

/** The attributes of a request for a card verifiable certificate, which a request of another type does not have. */
@Component
public class CvcRequestAttributes {

    public static final String HOLDER_REFERENCE_UUID = "82d05c39-97c1-4860-a110-cf3d17aadcc5";
    public static final String HOLDER_REFERENCE_ATTRIBUTE_NAME = "holderReference";
    public static final String HOLDER_REFERENCE_ATTRIBUTE_LABEL = "Holder Reference";

    private static final String HOLDER_REFERENCE_PATTERN = "^[A-Z]{2}[\\u0020-\\u007E\\u00A0-\\u00FF]{1,9}[0-9A-Z]{5}$";

    private static final Pattern HOLDER_REFERENCE = Pattern.compile(HOLDER_REFERENCE_PATTERN);

    private CvcRequestAttributes() {
    }

    public static boolean isHolderReference(String value) {
        return HOLDER_REFERENCE.matcher(value).matches();
    }

    @CoreAttributeDefinitions
    public static List<DataAttributeV3> cvcRequestAttributes() {
        return List.of(holderReferenceAttribute());
    }

    public static DataAttributeV3 holderReferenceAttribute() {
        List<BaseAttributeConstraint<?>> constraints = List
                .of(new RegexpAttributeConstraint("Holder Reference Validation",
                        "Holder Reference is a 2 letter country code, a mnemonic of up to 9 printable characters and a 5"
                                + " character sequence number of digits and upper case letters",
                        HOLDER_REFERENCE_PATTERN));
        DataAttributeV3 attr = new DataAttributeV3();
        attr.setUuid(HOLDER_REFERENCE_UUID);
        attr.setName(HOLDER_REFERENCE_ATTRIBUTE_NAME);
        attr.setDescription("Identifier of the public key of the request, for example SEILMTERM00001");
        attr.setType(AttributeType.DATA);
        attr.setContentType(AttributeContentType.STRING);
        attr.setConstraints(constraints);

        DataAttributeProperties props = new DataAttributeProperties();
        props.setLabel(HOLDER_REFERENCE_ATTRIBUTE_LABEL);
        props.setRequired(true);
        props.setReadOnly(false);
        props.setList(false);
        props.setVisible(true);
        props.setMultiSelect(false);
        attr.setProperties(props);
        return attr;
    }
}
