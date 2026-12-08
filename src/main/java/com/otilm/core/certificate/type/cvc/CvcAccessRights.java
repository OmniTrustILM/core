package com.otilm.core.certificate.type.cvc;

import com.otilm.api.model.core.certificate.CvcTerminalType;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * Names the terminal types and the access rights of a CVC, from the certificate holder authorization template of BSI
 * TR-03110: the relative authorization is one byte for an inspection system and a signature terminal, and five bytes
 * for an authentication terminal. A bit with no defined meaning is not named.
 */
public final class CvcAccessRights {

    public static final String INSPECTION_SYSTEM = CvcTerminalType.INSPECTION_SYSTEM.getCode();
    public static final String AUTHENTICATION_TERMINAL = CvcTerminalType.AUTHENTICATION_TERMINAL.getCode();
    public static final String SIGNATURE_TERMINAL = CvcTerminalType.SIGNATURE_TERMINAL.getCode();

    private static final int AUTHENTICATION_TERMINAL_BYTES = 5;
    private static final int FIRST_READ_BIT = 8;
    private static final int FIRST_DATA_GROUP = 1;
    private static final int LAST_DATA_GROUP = 22;
    private static final int FIRST_WRITE_DATA_GROUP = 17;
    private static final int PSA_BIT = 30;
    private static final int WRITE_DG22_BIT = 32;

    private static final Map<String, String> TERMINAL_TYPE_NAMES = Arrays
            .stream(CvcTerminalType.values())
            .collect(Collectors.toUnmodifiableMap(CvcTerminalType::getCode, CvcTerminalType::getLabel));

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
     * The names of the rights a relative authorization grants. Empty when the terminal type is not defined or the value
     * is not hexadecimal of the width the terminal type defines.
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

    /** The names of every right any terminal type defines, sorted. */
    public static List<String> allRightNames() {
        return RIGHTS.values().stream().flatMap(List::stream).map(Right::name).distinct().sorted().toList();
    }

    /** Where a right of this name is held, in each terminal type that defines one. */
    public static List<RightLocation> locationsOf(String rightName) {
        return RIGHTS
                .entrySet()
                .stream()
                .flatMap(entry -> entry
                        .getValue()
                        .stream()
                        .filter(right -> right.name().equals(rightName))
                        .map(right -> new RightLocation(entry.getKey(), widthOf(entry.getKey()), right.bit())))
                .toList();
    }

    /**
     * The place of a right in the relative authorization of a terminal type.
     *
     * @param bytes the width of the relative authorization in bytes
     * @param bit the position of the right, counted from the least significant bit of the value
     */
    public record RightLocation(String terminalType, int bytes, int bit) {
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
