package com.otilm.core.architecture;

import com.otilm.core.util.BaseSpringBootTest;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.lang.ArchRule;
import java.io.IOException;
import java.util.Date;
import java.util.List;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.hamcrest.MatcherAssert;
import org.hamcrest.Matchers;
import org.junit.Assert;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestTemplate;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.test.web.servlet.ResultMatcher;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;

/**
 * Evaluates each unfrozen {@link TestStyleArchTest} rule against a planted departure it must report and the nearest
 * compliant neighbour it must pass. Planted test methods are abstract, so no test runner executes them.
 */
class TestStyleArchSelfTest {

    private static final String PLANTED = "Planted departure that TestStyleArchSelfTest evaluates";

    // ── AssertionLibraries ───────────────────────────────────────────────────

    @Nested
    class AssertionLibraries {

        @ParameterizedTest
        @ValueSource(classes = {
                PlantedJunitAssertions.class,
                PlantedJunit4Assertions.class,
                PlantedHamcrestAssertions.class})
        void reportsTheMethod_whenItCallsAnAssertionLibraryOtherThanAssertJ(Class<?> departure) {
            // given
            JavaClasses planted = importPlanted(departure);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.noJunitOrHamcrestAssertions(), planted);

            // then
            assertThat(violations).singleElement().asString().contains("<" + departure.getName() + ".checksSum()>");
        }

        @Test
        void reportsTheMethodOnce_whenItCallsSeveralAssertions() {
            // given
            JavaClasses planted = importPlanted(PlantedRepeatedJunitAssertions.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.noJunitOrHamcrestAssertions(), planted);

            // then
            assertThat(violations).hasSize(1);
        }

        @Test
        void reportsEachOverload_whenSeveralOverloadsCallAssertions() {
            // given
            JavaClasses planted = importPlanted(PlantedOverloadedJunitAssertions.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.noJunitOrHamcrestAssertions(), planted);

            // then
            assertThat(violations)
                    .hasSize(2)
                    .anyMatch(violation -> violation.contains(".checksValue(int)>"))
                    .anyMatch(violation -> violation.contains(".checksValue(java.lang.String)>"));
        }

        @Test
        void namesTheEnclosingMethod_whenTheAssertionIsInALambda() {
            // given
            JavaClasses planted = importPlanted(PlantedJunitAssertionInLambda.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.noJunitOrHamcrestAssertions(), planted);

            // then
            assertThat(violations).singleElement().asString().contains("PlantedJunitAssertionInLambda.checksLater()>");
        }

        @Test
        void reportsTheMethod_whenItPassesAnAssertionAsAMethodReference() {
            // given
            JavaClasses planted = importPlanted(PlantedJunitAssertionByMethodReference.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.noJunitOrHamcrestAssertions(), planted);

            // then
            assertThat(violations)
                    .singleElement()
                    .asString()
                    .contains("PlantedJunitAssertionByMethodReference.checksEach()>");
        }

        @Test
        void passes_whenAMockMvcExpectationUsesAHamcrestMatcher() {
            // given
            JavaClasses planted = importPlanted(PlantedMockMvcMatcher.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.noJunitOrHamcrestAssertions(), planted);

            // then
            assertThat(violations).isEmpty();
        }

        @Test
        void passes_whenTheMethodAssertsWithAssertJ() {
            // given
            JavaClasses planted = importPlanted(PlantedAssertJAssertions.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.noJunitOrHamcrestAssertions(), planted);

            // then
            assertThat(violations).isEmpty();
        }
    }

    // ── ThrowsClauses ────────────────────────────────────────────────────────

    @Nested
    class ThrowsClauses {

        @Test
        void reportsTheMethod_whenItThrowsANarrowerType() {
            // given
            JavaClasses planted = importPlanted(PlantedNarrowThrows.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.testMethodsThrowNothingOrException(), planted);

            // then
            assertThat(violations).singleElement().asString().contains("PlantedNarrowThrows.readsFile()>");
        }

        @Test
        void reportsEachKindOfTestMethod_whenItThrowsANarrowerType() {
            // given
            JavaClasses planted = importPlanted(PlantedLegacyTestKinds.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.testMethodsThrowNothingOrException(), planted);

            // then
            assertThat(violations).hasSize(4);
        }

        @Test
        void passes_whenTheMethodThrowsExceptionOrNothing() {
            // given
            JavaClasses planted = importPlanted(PlantedBroadThrows.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.testMethodsThrowNothingOrException(), planted);

            // then
            assertThat(violations).isEmpty();
        }
    }

    // ── LifecycleNames ───────────────────────────────────────────────────────

    @Nested
    class LifecycleNames {

        @Test
        void reportsTheMethods_whenTheyHaveGenericNames() {
            // given
            JavaClasses planted = importPlanted(PlantedGenericLifecycle.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.lifecycleMethodsAreNamedForWhatTheyArrange(),
                    planted);

            // then
            assertThat(violations)
                    .hasSize(4)
                    .anyMatch(violation -> violation.contains(".setUp()>"))
                    .anyMatch(violation -> violation.contains(".tearDown()>"))
                    .anyMatch(violation -> violation.contains(".init()>"))
                    .anyMatch(violation -> violation.contains(".teardown()>"));
        }

        @Test
        void passes_whenTheMethodIsNamedForWhatItArranges() {
            // given
            JavaClasses planted = importPlanted(PlantedNamedLifecycle.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.lifecycleMethodsAreNamedForWhatTheyArrange(),
                    planted);

            // then
            assertThat(violations).isEmpty();
        }
    }

    // ── NestedClasses ────────────────────────────────────────────────────────

    @Nested
    class NestedClasses {

        @Test
        void reportsTheClass_whenItsNameEndsWithTests() {
            // given
            JavaClasses planted = importPlanted(PlantedNestedGroups.SigningTests.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.nestedClassesAreOneLevelDeepWithoutTestSuffix(),
                    planted);

            // then
            assertThat(violations).singleElement().asString().contains("PlantedNestedGroups$SigningTests>");
        }

        @Test
        void reportsTheClass_whenItIsNestedInAnotherNestedClass() {
            // given
            JavaClasses planted = importPlanted(PlantedNestedGroups.Export.class,
                    PlantedNestedGroups.Export.Pinned.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.nestedClassesAreOneLevelDeepWithoutTestSuffix(),
                    planted);

            // then
            assertThat(violations).singleElement().asString().contains("PlantedNestedGroups$Export$Pinned>");
        }

        @Test
        void passes_whenTheGroupIsOneLevelDeepAndNamedForWhatItGroups() {
            // given
            JavaClasses planted = importPlanted(PlantedNestedGroups.Signing.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.nestedClassesAreOneLevelDeepWithoutTestSuffix(),
                    planted);

            // then
            assertThat(violations).isEmpty();
        }
    }

    // ── BuilderClasses ───────────────────────────────────────────────────────

    @Nested
    class BuilderClasses {

        @Test
        void reportsTheClass_whenItIsNotPublicFinal() {
            // given
            JavaClasses planted = importPlanted(PlantedLooseBuilder.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.buildersArePublicFinalAndInMemory(), planted);

            // then
            assertThat(violations).hasSize(2).allMatch(violation -> violation.contains("PlantedLooseBuilder>"));
        }

        @ParameterizedTest
        @ValueSource(classes = {PlantedRepositoryBuilder.class, PlantedEntityManagerBuilder.class})
        void reportsTheClass_whenItDependsOnPersistence(Class<?> departure) {
            // given
            JavaClasses planted = importPlanted(departure);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.buildersArePublicFinalAndInMemory(), planted);

            // then
            assertThat(violations).singleElement().asString().contains("<" + departure.getName() + ">");
        }

        @Test
        void passes_whenTheBuilderIsPublicFinalAndInMemory() {
            // given
            JavaClasses planted = importPlanted(PlantedBuilder.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.buildersArePublicFinalAndInMemory(), planted);

            // then
            assertThat(violations).isEmpty();
        }
    }

    // ── FixtureClasses ───────────────────────────────────────────────────────

    @Nested
    class FixtureClasses {

        @Test
        void reportsTheClass_whenItIsOpenAndInstantiable() {
            // given
            JavaClasses planted = importPlanted(PlantedOpenFixtures.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.fixturesArePublicFinalWithPrivateConstructors(),
                    planted);

            // then
            assertThat(violations)
                    .hasSize(3)
                    .allMatch(violation -> violation.contains("TestStyleArchSelfTest$PlantedOpenFixtures"));
        }

        @Test
        void passes_whenTheClassIsPublicFinalWithAPrivateConstructor() {
            // given
            JavaClasses planted = importPlanted(PlantedFixtures.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.fixturesArePublicFinalWithPrivateConstructors(),
                    planted);

            // then
            assertThat(violations).isEmpty();
        }
    }

    // ── SpringBootTestPlacement ──────────────────────────────────────────────

    @Nested
    class SpringBootTestPlacement {

        @Test
        void reportsTheClass_whenItDeclaresItsOwnSpringBootTest() {
            // given
            JavaClasses planted = importPlanted(PlantedSpringBootTestCarrier.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.onlyBaseClassesCarrySpringBootTest(), planted);

            // then
            assertThat(violations).singleElement().asString().contains("PlantedSpringBootTestCarrier>");
        }

        @Test
        void passes_whenTheBaseClassDeclaresIt() {
            // given
            JavaClasses planted = importPlanted(BaseSpringBootTest.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.onlyBaseClassesCarrySpringBootTest(), planted);

            // then
            assertThat(violations).isEmpty();
        }
    }

    // ── GivenWhenThenBlocks ──────────────────────────────────────────────────

    @Nested
    class GivenWhenThenBlocks {

        @ParameterizedTest
        @ValueSource(
                classes = {PlantedUnlabelledTest.class, PlantedMisorderedBlocks.class, PlantedCombinedWhenThen.class})
        void reportsTheTest_whenItsBlocksAreMissingOrOutOfOrder(Class<?> departure) {
            // given
            JavaClasses planted = importPlanted(departure);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.testMethodsHaveGivenWhenThenBlocks(), planted);

            // then
            assertThat(violations).singleElement().asString().contains("<" + departure.getName() + ".addsNumbers()>");
        }

        @Test
        void reportsTheUnlabelledOverload_whenOverloadsShareASimpleParameterTypeName() {
            // given
            JavaClasses planted = importPlanted(PlantedOverloadsSharingASimpleName.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.testMethodsHaveGivenWhenThenBlocks(), planted);

            // then
            assertThat(violations).singleElement().asString().contains(".checksTheDate(java.util.Date)>");
        }

        @Test
        void reportsTheUnlabelledOverload_whenAGenericOverloadErasesToObject() {
            // given
            JavaClasses planted = importPlanted(PlantedGenericOverload.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.testMethodsHaveGivenWhenThenBlocks(), planted);

            // then
            assertThat(violations).singleElement().asString().contains(".checksTheValue(java.lang.Object)>");
        }

        @Test
        void passes_whenEachTestLabelsItsBlocks() {
            // given
            JavaClasses planted = importPlanted(PlantedLabelledTests.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.testMethodsHaveGivenWhenThenBlocks(), planted);

            // then
            assertThat(violations).isEmpty();
        }
    }

    // ── ExceptionCalls ───────────────────────────────────────────────────────

    @Nested
    class ExceptionCalls {

        @ParameterizedTest
        @ValueSource(classes = {
                PlantedInlineThrownBy.class,
                PlantedInlineIsThrownBy.class,
                PlantedMethodReferenceThrownBy.class,
                PlantedDescribedInlineThrownBy.class})
        void reportsTheTest_whenItAssertsOnACallWrittenInline(Class<?> departure) {
            // given
            JavaClasses planted = importPlanted(departure);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.exceptionTestsBindTheCallToAThrowingCallable(),
                    planted);

            // then
            assertThat(violations)
                    .singleElement()
                    .asString()
                    .contains("<" + departure.getName() + ".rejectsTheCall()>");
        }

        @Test
        void passes_whenTheCallIsBoundToAThrowingCallable() {
            // given
            JavaClasses planted = importPlanted(PlantedBoundCallable.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.exceptionTestsBindTheCallToAThrowingCallable(),
                    planted);

            // then
            assertThat(violations).isEmpty();
        }
    }

    // ── HelperPlacement ──────────────────────────────────────────────────────

    @Nested
    class HelperPlacement {

        @ParameterizedTest
        @ValueSource(classes = {PlantedHelperAboveTests.class, PlantedSharedHelperAboveGroups.class})
        void reportsTheHelper_whenItSitsAboveATestOrGroup(Class<?> departure) {
            // given
            JavaClasses planted = importPlanted(departure);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.helpersSitBelowTheTestsAndGroups(), planted);

            // then
            assertThat(violations).singleElement().asString().contains("<" + departure.getName() + ".doubled(int)>");
        }

        @Test
        void passes_whenHelpersFollowTheTestsAndGroups() {
            // given
            JavaClasses planted = importPlanted(PlantedSeparatedGroups.class, PlantedSeparatedGroups.Doubling.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.helpersSitBelowTheTestsAndGroups(), planted);

            // then
            assertThat(violations).isEmpty();
        }
    }

    // ── SeparatorLines ───────────────────────────────────────────────────────

    @Nested
    class SeparatorLines {

        @Test
        void reportsTheGroup_whenNoSeparatorLineNamesIt() {
            // given
            JavaClasses planted = importPlanted(PlantedUnseparatedGroup.class, PlantedUnseparatedGroup.Doubling.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.separatorLinesOpenGroupsAndHelpers(), planted);

            // then
            assertThat(violations).singleElement().asString().contains("PlantedUnseparatedGroup$Doubling>");
        }

        @Test
        void reportsTheFirstHelper_whenNoSeparatorLineOpensTheHelpers() {
            // given
            JavaClasses planted = importPlanted(PlantedUnseparatedHelpers.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.separatorLinesOpenGroupsAndHelpers(), planted);

            // then
            assertThat(violations).singleElement().asString().contains("PlantedUnseparatedHelpers.doubled(int)>");
        }

        @Test
        void passes_whenSeparatorLinesOpenTheGroupsAndHelpers() {
            // given
            JavaClasses planted = importPlanted(PlantedSeparatedGroups.class, PlantedSeparatedGroups.Doubling.class);

            // when
            List<String> violations = violationsOf(TestStyleArchTest.separatorLinesOpenGroupsAndHelpers(), planted);

            // then
            assertThat(violations).isEmpty();
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private static JavaClasses importPlanted(Class<?>... planted) {
        return new ClassFileImporter().importClasses(planted);
    }

    private static List<String> violationsOf(ArchRule rule, JavaClasses planted) {
        return rule.evaluate(planted).getFailureReport().getDetails();
    }

    // ── Planted samples ──────────────────────────────────────────────────────

    static class PlantedJunitAssertions {

        void checksSum() {
            Assertions.assertEquals(2, 1 + 1);
        }
    }

    static class PlantedJunit4Assertions {

        void checksSum() {
            Assert.assertEquals(2, 1 + 1);
        }
    }

    static class PlantedHamcrestAssertions {

        void checksSum() {
            MatcherAssert.assertThat(1 + 1, Matchers.is(2));
        }
    }

    static class PlantedRepeatedJunitAssertions {

        void checksSumAndProduct() {
            Assertions.assertEquals(2, 1 + 1);
            Assertions.assertEquals(1, 1 * 1);
        }
    }

    static class PlantedOverloadedJunitAssertions {

        void checksValue(int value) {
            Assertions.assertEquals(2, value);
        }

        void checksValue(String value) {
            Assertions.assertEquals("2", value);
        }
    }

    static class PlantedJunitAssertionInLambda {

        void checksLater() {
            Runnable check = () -> Assertions.assertTrue(true);
            check.run();
        }
    }

    static class PlantedJunitAssertionByMethodReference {

        void checksEach() {
            List.of(1, 2).forEach(Assertions::assertNotNull);
        }
    }

    static class PlantedMockMvcMatcher {

        ResultMatcher expectsTheRefusal() {
            return jsonPath("$.message").value(Matchers.containsString("refused"));
        }
    }

    static class PlantedAssertJAssertions {

        void checksSum() {
            assertThat(1 + 1).isEqualTo(2);
        }
    }

    abstract static class PlantedNarrowThrows {

        @Test
        abstract void readsFile() throws IOException;
    }

    abstract static class PlantedBroadThrows {

        @Test
        abstract void readsFile() throws Exception;

        @Test
        abstract void addsNumbers();
    }

    @TestInstance(TestInstance.Lifecycle.PER_CLASS)
    abstract static class PlantedGenericLifecycle {

        @BeforeAll
        abstract void init();

        @BeforeEach
        abstract void setUp();

        @AfterEach
        abstract void tearDown();

        @AfterAll
        abstract void teardown();
    }

    abstract static class PlantedNamedLifecycle {

        @BeforeEach
        abstract void createCertificate();

        @AfterEach
        abstract void stopMockServer();
    }

    abstract static class PlantedLegacyTestKinds {

        @ParameterizedTest
        abstract void testParameterized() throws IOException;

        @RepeatedTest(2)
        abstract void testRepeated() throws IOException;

        @TestFactory
        abstract List<DynamicTest> testFactory() throws IOException;

        @TestTemplate
        abstract void testTemplate() throws IOException;
    }

    static class PlantedNestedGroups {

        @Nested
        class Signing {
        }

        @Nested
        class SigningTests {
        }

        @Nested
        class Export {

            @Nested
            class Pinned {
            }
        }
    }

    static class PlantedOpenFixtures {
    }

    public static final class PlantedFixtures {

        private PlantedFixtures() {
        }
    }

    @Disabled(PLANTED)
    static class PlantedUnlabelledTest {

        @Test
        void addsNumbers() {
            int sum = 1 + 1;
            assertThat(sum).isEqualTo(2);
        }
    }

    @Disabled(PLANTED)
    static class PlantedMisorderedBlocks {

        @Test
        void addsNumbers() {
            // when
            int sum = 1 + 1;

            // given
            int expected = 2;

            // then
            assertThat(sum).isEqualTo(expected);
        }
    }

    @Disabled(PLANTED)
    static class PlantedCombinedWhenThen {

        @Test
        void addsNumbers() {
            // given
            int augend = 1;

            // when / then
            assertThat(augend + 1).isEqualTo(2);
        }
    }

    @Disabled(PLANTED)
    static class PlantedLabelledTests {

        @Test
        void addsNumbers() {
            // given
            int augend = 1;

            // when
            int sum = augend + 1;

            // then
            assertThat(sum).isEqualTo(2);
        }

        @Test
        void subtractsNumbers() {
            // given: a minuend larger than the subtrahend
            int minuend = 3;

            // when
            int difference = minuend - 1;

            // then
            assertThat(difference).isEqualTo(2);
        }

        @ParameterizedTest
        @ValueSource(ints = {1, 2})
        void keepsTheValue_whenAddingZero(int value) {
            // given — the parameter alone

            // when
            int sum = value + 0;

            // then
            assertThat(sum).isEqualTo(value);
        }
    }

    @Disabled(PLANTED)
    static class PlantedInlineThrownBy {

        @Test
        void rejectsTheCall() {
            assertThatThrownBy(() -> Math.floorDiv(1, 0)).isInstanceOf(ArithmeticException.class);
        }
    }

    @Disabled(PLANTED)
    static class PlantedDescribedInlineThrownBy {

        @Test
        void rejectsTheCall() {
            assertThatThrownBy(() -> Math.floorDiv(1, 0), "dividing by %d", 0).isInstanceOf(ArithmeticException.class);
        }
    }

    @Disabled(PLANTED)
    static class PlantedInlineIsThrownBy {

        @Test
        void rejectsTheCall() {
            assertThatExceptionOfType(ArithmeticException.class).isThrownBy(() -> Math.floorDiv(1, 0));
        }
    }

    @Disabled(PLANTED)
    static class PlantedMethodReferenceThrownBy {

        @Test
        void rejectsTheCall() {
            assertThatThrownBy(Thread::dumpStack).isInstanceOf(IllegalStateException.class);
        }
    }

    @Disabled(PLANTED)
    static class PlantedBoundCallable {

        @Test
        void rejectsTheCall() {
            // given
            int zero = 0;

            // when
            ThrowingCallable divideByZero = () -> Math.floorDiv(1, zero);

            // then
            assertThatThrownBy(divideByZero).isInstanceOf(ArithmeticException.class);
        }
    }

    @Disabled(PLANTED)
    static class PlantedHelperAboveTests {

        private static int doubled(int value) {
            return value * 2;
        }

        @Test
        void doublesTheValue() {
            assertThat(doubled(2)).isEqualTo(4);
        }
    }

    @Disabled(PLANTED)
    static class PlantedSharedHelperAboveGroups {

        private static int doubled(int value) {
            return value * 2;
        }

        @Nested
        class Doubling {

            @Test
            void doublesTheValue() {
                assertThat(doubled(2)).isEqualTo(4);
            }
        }
    }

    @Disabled(PLANTED)
    static class PlantedUnseparatedGroup {

        @Nested
        class Doubling {

            @Test
            void doublesTheValue() {
                assertThat(2 * 2).isEqualTo(4);
            }
        }
    }

    @Disabled(PLANTED)
    static class PlantedUnseparatedHelpers {

        @Test
        void doublesTheValue() {
            assertThat(doubled(2)).isEqualTo(4);
        }

        private static int doubled(int value) {
            return value * 2;
        }
    }

    @Disabled(PLANTED)
    static class PlantedSeparatedGroups {

        @BeforeEach
        void arrangeNothing() {
        }

        // ── Doubling ─────────────────────────────────────────────────────────

        @Nested
        class Doubling {

            @Test
            void doublesTheValue() {
                assertThat(doubled(2)).isEqualTo(4);
            }
        }

        // ── Helpers ──────────────────────────────────────────────────────────

        private static int doubled(int value) {
            return value * 2;
        }
    }

    @Disabled(PLANTED)
    static class PlantedOverloadsSharingASimpleName {

        @Test
        void checksTheDate(java.sql.Date date) {
            // given
            long epoch = 0;

            // when
            long time = date.getTime() - epoch;

            // then
            assertThat(time).isNotNegative();
        }

        @Test
        void checksTheDate(Date date) {
            assertThat(date).isNotNull();
        }
    }

    @Disabled(PLANTED)
    static class PlantedGenericOverload {

        @Test
        void checksTheValue(String value) {
            // given
            String expected = "2";

            // when
            boolean same = expected.equals(value);

            // then
            assertThat(same).isTrue();
        }

        @Test
        <T> void checksTheValue(T value) {
            assertThat(value).isNotNull();
        }
    }
}
