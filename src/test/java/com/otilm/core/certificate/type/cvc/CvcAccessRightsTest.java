package com.otilm.core.certificate.type.cvc;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.arguments;

class CvcAccessRightsTest {

    private static final String INSPECTION_SYSTEM = "0.4.0.127.0.7.3.1.2.1";
    private static final String AUTHENTICATION_TERMINAL = "0.4.0.127.0.7.3.1.2.2";
    private static final String SIGNATURE_TERMINAL = "0.4.0.127.0.7.3.1.2.3";

    // ── TerminalTypeName ─────────────────────────────────────────────────────
    @Nested
    class TerminalTypeName {

        @ParameterizedTest
        @MethodSource("terminalTypesWithTheirNames")
        void namesTheTerminalType_whenItIsOneOfTheDefinedTypes(String terminalType, String expectedName) {
            // given — an object identifier the specification defines

            // when
            Optional<String> name = CvcAccessRights.terminalTypeName(terminalType);

            // then
            assertThat(name).contains(expectedName);
        }

        @Test
        void namesNoTerminalType_whenThereIsNone() {
            // given
            String none = null;

            // when
            Optional<String> name = CvcAccessRights.terminalTypeName(none);

            // then
            assertThat(name).isEmpty();
        }

        @Test
        void namesNoTerminalType_whenTheIdentifierIsNotDefined() {
            // given
            String unknown = "0.4.0.127.0.7.3.1.2.9";

            // when
            Optional<String> name = CvcAccessRights.terminalTypeName(unknown);

            // then
            assertThat(name).isEmpty();
        }

        // ── Helpers ──────────────────────────────────────────────────────────
        private static Stream<Arguments> terminalTypesWithTheirNames() {
            return Stream
                    .of(arguments(INSPECTION_SYSTEM, "Inspection system"),
                            arguments(AUTHENTICATION_TERMINAL, "Authentication terminal"),
                            arguments(SIGNATURE_TERMINAL, "Signature terminal"));
        }
    }

    // ── RightNames ───────────────────────────────────────────────────────────
    @Nested
    class RightNames {

        @ParameterizedTest
        @MethodSource("inspectionSystemRights")
        void namesTheRightsOfAnInspectionSystem_whenTheBitsAreSet(String accessRights, List<String> expected) {
            // given — the single byte of the relative authorization, without the role bits

            // when
            Optional<List<String>> names = CvcAccessRights.rightNames(INSPECTION_SYSTEM, accessRights);

            // then
            assertThat(names).contains(expected);
        }

        @ParameterizedTest
        @MethodSource("signatureTerminalRights")
        void namesTheRightsOfASignatureTerminal_whenTheBitsAreSet(String accessRights, List<String> expected) {
            // given — the single byte of the relative authorization, without the role bits

            // when
            Optional<List<String>> names = CvcAccessRights.rightNames(SIGNATURE_TERMINAL, accessRights);

            // then
            assertThat(names).contains(expected);
        }

        @ParameterizedTest
        @MethodSource("authenticationTerminalRightsByBit")
        void namesExactlyOneRight_whenTheAuthenticationTerminalHasOneBitSet(int bit, String expectedName) {
            // given — the five bytes of the relative authorization with only this bit set
            String onlyThisBit = String.format("%010x", 1L << bit);

            // when
            Optional<List<String>> names = CvcAccessRights.rightNames(AUTHENTICATION_TERMINAL, onlyThisBit);

            // then
            assertThat(names).contains(List.of(expectedName));
        }

        @Test
        void namesNoRight_whenTheAuthenticationTerminalSetsTheUndefinedBit() {
            // given — bit 31 carries no right
            String undefinedBit = String.format("%010x", 1L << 31);

            // when
            Optional<List<String>> names = CvcAccessRights.rightNames(AUTHENTICATION_TERMINAL, undefinedBit);

            // then
            assertThat(names).contains(List.of());
        }

        @Test
        void namesOnlyTheDefinedRight_whenAnInspectionSystemAlsoSetsReservedBits() {
            // given — bit 0 is Read DG3, bit 2 is reserved
            String fingerprintAndReserved = "05";

            // when
            Optional<List<String>> names = CvcAccessRights.rightNames(INSPECTION_SYSTEM, fingerprintAndReserved);

            // then
            assertThat(names).contains(List.of("Read DG3 (fingerprint)"));
        }

        @Test
        void namesEveryRightExceptThePrivilegedTerminal_whenTheAuthenticationTerminalHasThem() {
            // given — write DG17 to DG21, read DG1 to DG21, and all special functions but the privileged terminal
            String accessRights = "3e1ffffff7";

            // when
            Optional<List<String>> names = CvcAccessRights.rightNames(AUTHENTICATION_TERMINAL, accessRights);

            // then
            assertThat(names).isPresent();
            assertThat(names.get())
                    .contains("Age verification", "Municipality ID verification", "Restricted identification",
                            "CAN allowed", "PIN management", "Install certificate", "Install qualified certificate",
                            "Read DG1", "Read DG21", "Write DG17", "Write DG21")
                    .doesNotContain("Privileged terminal", "Read DG22", "Write DG22", "PSA");
            assertThat(names.get()).hasSize(7 + 21 + 5);
        }

        @Test
        void namesTheRightsInTheOrderOfTheirGroups_whenTheAuthenticationTerminalHasSeveral() {
            // given — write DG18, read DG2 and the age verification
            String accessRights = "1000000201";

            // when
            Optional<List<String>> names = CvcAccessRights.rightNames(AUTHENTICATION_TERMINAL, accessRights);

            // then
            assertThat(names).contains(List.of("Age verification", "Read DG2", "Write DG18"));
        }

        @Test
        void namesTheDataGroupsOfTheNewestLayout_whenDg22AndTheSpecialBitsAreSet() {
            // given — write DG22, read DG22, PSA and the privileged terminal
            String accessRights = "0160000008";

            // when
            Optional<List<String>> names = CvcAccessRights.rightNames(AUTHENTICATION_TERMINAL, accessRights);

            // then
            assertThat(names).contains(List.of("Privileged terminal", "Read DG22", "Write DG22", "PSA"));
        }

        @Test
        void namesNoRights_whenNoBitIsSet() {
            // given
            String accessRights = "00";

            // when
            Optional<List<String>> names = CvcAccessRights.rightNames(INSPECTION_SYSTEM, accessRights);

            // then
            assertThat(names).contains(List.of());
        }

        @Test
        void namesNoRights_whenTheTerminalTypeIsNotDefined() {
            // given
            String unknown = "0.4.0.127.0.7.3.1.2.9";

            // when
            Optional<List<String>> names = CvcAccessRights.rightNames(unknown, "03");

            // then
            assertThat(names).isEmpty();
        }

        @Test
        void namesNoRights_whenThereIsNoTerminalType() {
            // given
            String none = null;

            // when
            Optional<List<String>> names = CvcAccessRights.rightNames(none, "03");

            // then
            assertThat(names).isEmpty();
        }

        @ParameterizedTest
        @MethodSource("unreadableAccessRights")
        void namesNoRights_whenTheAccessRightsAreNotTheWidthOfTheTerminalType(String terminalType,
                String accessRights) {
            // given — a value the terminal type does not define

            // when
            Optional<List<String>> names = CvcAccessRights.rightNames(terminalType, accessRights);

            // then
            assertThat(names).isEmpty();
        }

        // ── Helpers ──────────────────────────────────────────────────────────
        private static Stream<Arguments> inspectionSystemRights() {
            return Stream
                    .of(arguments("01", List.of("Read DG3 (fingerprint)")), arguments("02", List.of("Read DG4 (iris)")),
                            arguments("03", List.of("Read DG3 (fingerprint)", "Read DG4 (iris)")));
        }

        private static Stream<Arguments> authenticationTerminalRightsByBit() {
            List<Arguments> cases = new ArrayList<>(List
                    .of(arguments(0, "Age verification"), arguments(1, "Municipality ID verification"),
                            arguments(2, "Restricted identification"), arguments(3, "Privileged terminal"),
                            arguments(4, "CAN allowed"), arguments(5, "PIN management"),
                            arguments(6, "Install certificate"), arguments(7, "Install qualified certificate"),
                            arguments(30, "PSA")));
            for (int group = 1; group <= 22; group++) {
                cases.add(arguments(7 + group, "Read DG" + group));
            }
            for (int group = 17; group <= 22; group++) {
                cases.add(arguments(54 - group, "Write DG" + group));
            }
            return cases.stream();
        }

        private static Stream<Arguments> signatureTerminalRights() {
            return Stream
                    .of(arguments("01", List.of("Generate electronic signature")),
                            arguments("02", List.of("Generate qualified electronic signature")), arguments("03", List
                                    .of("Generate electronic signature", "Generate qualified electronic signature")));
        }

        private static Stream<Arguments> unreadableAccessRights() {
            return Stream
                    .of(arguments(INSPECTION_SYSTEM, "0003"), arguments(AUTHENTICATION_TERMINAL, "03"),
                            arguments(INSPECTION_SYSTEM, "zz"), arguments(INSPECTION_SYSTEM, ""),
                            arguments(INSPECTION_SYSTEM, null));
        }
    }

    // ── RightLocations ───────────────────────────────────────────────────────
    @Nested
    class RightLocations {

        @Test
        void locatesARightInTheTerminalTypeThatDefinesIt_whenTheNameIsOfOneTerminalType() {
            // given
            String writeDataGroup22 = "Write DG22";

            // when
            List<CvcAccessRights.RightLocation> locations = CvcAccessRights.locationsOf(writeDataGroup22);

            // then
            assertThat(locations).containsExactly(new CvcAccessRights.RightLocation(AUTHENTICATION_TERMINAL, 5, 32));
        }

        @Test
        void locatesNothing_whenNoTerminalTypeDefinesTheName() {
            // given
            String undefinedRight = "Read DG99";

            // when
            List<CvcAccessRights.RightLocation> locations = CvcAccessRights.locationsOf(undefinedRight);

            // then
            assertThat(locations).isEmpty();
        }
    }

    // ── AllRightNames ────────────────────────────────────────────────────────
    @Nested
    class AllRightNames {

        @Test
        void listsEveryRightOnceInOrder() {
            // given — the 8 special functions, read DG1 to DG22, write DG17 to DG22 and PSA of an authentication
            // terminal, the two rights of an inspection system and the two of a signature terminal

            // when
            List<String> names = CvcAccessRights.allRightNames();

            // then
            assertThat(names).hasSize(8 + 22 + 6 + 1 + 2 + 2).doesNotHaveDuplicates().isSorted();
        }
    }
}
