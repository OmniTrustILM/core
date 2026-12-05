package com.otilm.core.certificate.type.cvc;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Names the terminal types and the access rights of a CVC, from the certificate holder authorization template of BSI
 * TR-03110: the relative authorization is one byte for an inspection system and a signature terminal, and five bytes
 * for an authentication terminal. A bit with no defined meaning is not named.
 */
public final class CvcAccessRights {

    public static final String INSPECTION_SYSTEM = "0.4.0.127.0.7.3.1.2.1";
    public static final String AUTHENTICATION_TERMINAL = "0.4.0.127.0.7.3.1.2.2";
    public static final String SIGNATURE_TERMINAL = "0.4.0.127.0.7.3.1.2.3";

    private static final int AUTHENTICATION_TERMINAL_BYTES = 5;
    private static final int FIRST_READ_BIT = 8;
    private static final int FIRST_DATA_GROUP = 1;
    private static final int LAST_DATA_GROUP = 22;
    private static final int FIRST_WRITE_DATA_GROUP = 17;
    private static final int PSA_BIT = 30;
    private static final int WRITE_DG22_BIT = 32;

    private static final Map<String, String> TERMINAL_TYPE_NAMES = Map
            .of(INSPECTION_SYSTEM, "Inspection system", AUTHENTICATION_TERMINAL, "Authentication terminal",
                    SIGNATURE_TERMINAL, "Signature terminal");

    private static final Map<String, List<Right>> RIGHTS = Map
            .of(INSPECTION_SYSTEM, List.of(new Right(0, "Read DG3 (fingerprint)"), new Right(1, "Read DG4 (iris)")),
                    SIGNATURE_TERMINAL,
                    List
                            .of(new Right(0, "Generate electronic signature"),
                                    new Right(1, "Generate qualified electronic signature")),
                    AUTHENTICATION_TERMINAL, authenticationTerminalRights());

    private CvcAccessRights() {
    }

    /** The name of a terminal type, empty when the object identifier is none the specification defines, or absent. */
    public static Optional<String> terminalTypeName(String terminalType) {
        return terminalType == null ? Optional.empty() : Optional.ofNullable(TERMINAL_TYPE_NAMES.get(terminalType));
    }

    /**
     * The names of the rights a relative authorization grants, in the order of the specification's groups. Empty when
     * the terminal type is not defined or the value is not hexadecimal of the width the terminal type defines.
     *
     * @param accessRights the relative authorization in hexadecimal, without the two bits that carry the role
     */
    public static Optional<List<String>> rightNames(String terminalType, String accessRights) {
        List<Right> rights = terminalType == null ? null : RIGHTS.get(terminalType);
        if (rights == null || accessRights == null || accessRights.length() != 2 * widthOf(terminalType)
                || !accessRights.matches("[0-9a-fA-F]+")) {
            return Optional.empty();
        }
        BigInteger value = new BigInteger(accessRights, 16);
        List<String> names = new ArrayList<>();
        for (Right right : rights) {
            if (value.testBit(right.bit())) {
                names.add(right.name());
            }
        }
        return Optional.of(names);
    }

    private static int widthOf(String terminalType) {
        return AUTHENTICATION_TERMINAL.equals(terminalType) ? AUTHENTICATION_TERMINAL_BYTES : 1;
    }

    /** The special functions, then reading and writing by data group, then the pseudonymous signature bit. */
    private static List<Right> authenticationTerminalRights() {
        List<Right> rights = new ArrayList<>(List
                .of(new Right(0, "Age verification"), new Right(1, "Municipality ID verification"),
                        new Right(2, "Restricted identification"), new Right(3, "Privileged terminal"),
                        new Right(4, "CAN allowed"), new Right(5, "PIN management"),
                        new Right(6, "Install certificate"), new Right(7, "Install qualified certificate")));
        for (int group = FIRST_DATA_GROUP; group <= LAST_DATA_GROUP; group++) {
            rights.add(new Right(FIRST_READ_BIT + group - FIRST_DATA_GROUP, "Read DG" + group));
        }
        for (int group = FIRST_WRITE_DATA_GROUP; group <= LAST_DATA_GROUP; group++) {
            rights.add(new Right(WRITE_DG22_BIT + LAST_DATA_GROUP - group, "Write DG" + group));
        }
        rights.add(new Right(PSA_BIT, "PSA"));
        return List.copyOf(rights);
    }

    private record Right(int bit, String name) {
    }
}
