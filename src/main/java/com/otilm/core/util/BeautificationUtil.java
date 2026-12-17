package com.otilm.core.util;

import org.apache.commons.lang3.StringUtils;

public class BeautificationUtil {
    public static String camelToHumanForm(String word) {
        return StringUtils.capitalize(StringUtils.join(StringUtils.splitByCharacterTypeCamelCase(word), ' '));
    }

    /** The count with its noun, which takes an "s" unless the count is one: "1 attribute", "2 attributes". */
    public static String counted(long count, String noun) {
        return count == 1 ? "1 " + noun : count + " " + noun + "s";
    }
}
