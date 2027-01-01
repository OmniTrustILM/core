package com.otilm.core.util.seeders;

import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.custom.CustomAttributeCreateRequestDto;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.service.AttributeExternalService;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import static com.otilm.core.util.builders.RequestAttributeV3Builder.aCustomAttribute;

/** Seeds custom attribute definitions through the attribute service, as an administrator creates them. */
@Component
public class CustomAttributeSeeder {

    @Autowired
    private AttributeExternalService attributeService;

    /**
     * Seeds an optional text attribute of the resource.
     *
     * @return a value of the attribute, ready for a request
     */
    public RequestAttribute seedTextAttribute(Resource resource, String name) throws Exception {
        var definition = new CustomAttributeCreateRequestDto();
        definition.setName(name);
        definition.setLabel(name);
        definition.setResources(List.of(resource));
        definition.setContentType(AttributeContentType.STRING);
        String uuid = attributeService.createCustomAttribute(definition).getUuid();
        return aCustomAttribute().withUuid(uuid).withName(name).withStringContent("value").build();
    }
}
