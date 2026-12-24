package com.otilm.core.architecture;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.core.aop.OutsideTransaction;
import com.otilm.core.architecture.service.writer.ServiceInTheWriterPackage;
import com.otilm.core.service.store.Store;
import com.otilm.core.service.writer.Writer;
import com.tngtech.archunit.base.DescribedPredicate;
import com.tngtech.archunit.core.domain.JavaAnnotation;
import com.tngtech.archunit.core.domain.JavaCall;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.domain.JavaMethod;
import com.tngtech.archunit.core.domain.JavaMethodCall;
import com.tngtech.archunit.core.domain.properties.HasAnnotations;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchCondition;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.lang.ConditionEvents;
import com.tngtech.archunit.lang.EvaluationResult;
import com.tngtech.archunit.lang.SimpleConditionEvent;
import com.tngtech.archunit.library.dependencies.SliceAssignment;
import com.tngtech.archunit.library.dependencies.SliceIdentifier;
import com.tngtech.archunit.library.freeze.FreezingArchRule;
import jakarta.persistence.EntityManager;
import java.lang.annotation.Annotation;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.cache.CacheManager;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.Repository;
import org.springframework.stereotype.Component;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.methods;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noMethods;
import static com.tngtech.archunit.library.dependencies.SlicesRuleDefinition.slices;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Named.named;
import static org.junit.jupiter.params.provider.Arguments.arguments;

/**
 * Checks that every class keeps to its transactional role, one lettered rule per section below. A frozen rule fails
 * only on violations missing from its store in {@code archunit_store}.
 */
@AnalyzeClasses(packages = "com.otilm.core", importOptions = ImportOption.DoNotIncludeTests.class)
public class TransactionalBoundaryArchTest {

    private static final Set<String> FORBIDDEN_REPO_WRITE_METHODS = Set
            .of("save", "saveAll", "saveAndFlush", "delete", "deleteAll", "deleteAllInBatch", "deleteInBatch", "flush");

    private static final DescribedPredicate<JavaMethod> EFFECTIVELY_NOT_SUPPORTED = new DescribedPredicate<>(
            "be effectively @Transactional(NOT_SUPPORTED)") {
        @Override
        public boolean test(JavaMethod method) {
            return effectivePropagation(method) == Propagation.NOT_SUPPORTED;
        }
    };

    // ---- Rule A: no repository writes from NOT_SUPPORTED methods ----
    // Outside a transaction each save or delete commits on its own and later changes to the entity are lost.

    @ArchTest
    static final ArchRule no_repository_writes_from_not_supported_methods = methods()
            .that(EFFECTIVELY_NOT_SUPPORTED)
            .should(new ArchCondition<JavaMethod>("not call a forbidden write method on a Repository") {
                @Override
                public void check(JavaMethod method, ConditionEvents events) {
                    for (JavaMethodCall call : method.getMethodCallsFromSelf()) {
                        JavaClass owner = call.getTargetOwner();
                        if (!owner.isAssignableTo(Repository.class)) {
                            continue;
                        }
                        if (FORBIDDEN_REPO_WRITE_METHODS.contains(call.getName())) {
                            events
                                    .add(SimpleConditionEvent
                                            .violated(method,
                                                    method.getFullName()
                                                            + " (effectively NOT_SUPPORTED) calls forbidden write '"
                                                            + call.getName() + "' on " + owner.getSimpleName()
                                                            + " — use a *Writer bean instead"));
                        }
                    }
                }
            });

    // ---- Rule B: no @Transactional on repositories ----
    // The transaction boundary lives on writers and stores.

    @ArchTest
    static final ArchRule no_transactional_on_repository_classes = noClasses()
            .that()
            .resideInAPackage("..dao.repository..")
            .should()
            .beAnnotatedWith(Transactional.class);

    @ArchTest
    static final ArchRule no_transactional_on_repository_methods = noMethods()
            .that()
            .areDeclaredInClassesThat()
            .resideInAPackage("..dao.repository..")
            .should()
            .beAnnotatedWith(Transactional.class);

    // ---- Rule C: @Modifying repo methods only called from writers and stores ----

    /** The rule starts from the {@code @Modifying} methods, so it sees every caller of each one. */
    static final ArchRule MODIFYING_CALLERS = methods()
            .that()
            .areAnnotatedWith(Modifying.class)
            .should(new ArchCondition<JavaMethod>("only be called from a @Writer or a @Store") {
                @Override
                public void check(JavaMethod method, ConditionEvents events) {
                    for (JavaCall<?> call : method.getCallsOfSelf()) {
                        JavaClass caller = call.getOriginOwner();
                        if (caller.isAnnotatedWith(Writer.class) || caller.isAnnotatedWith(Store.class)) {
                            continue;
                        }
                        events
                                .add(SimpleConditionEvent
                                        .violated(call,
                                                caller.getName() + " calls @Modifying "
                                                        + method.getOwner().getSimpleName() + "." + method.getName()
                                                        + "() from neither a @Writer nor a @Store"));
                    }
                }
            });

    @ArchTest
    static final ArchRule modifying_repo_methods_only_called_from_writers_and_stores = FreezingArchRule
            .freeze(MODIFYING_CALLERS);

    // ---- Rule D: writer methods open or join a unit, store methods only join one ----

    static final ArchRule WRITER_PROPAGATION = methods()
            .that()
            .areDeclaredInClassesThat()
            .areAnnotatedWith(Writer.class)
            .and()
            .arePublic()
            .should(haveEffectivePropagation(Propagation.REQUIRED));

    @ArchTest
    static final ArchRule writer_methods_are_transactional_required = FreezingArchRule.freeze(WRITER_PROPAGATION);

    @ArchTest
    static final ArchRule store_methods_are_transactional_mandatory = methods()
            .that()
            .areDeclaredInClassesThat()
            .areAnnotatedWith(Store.class)
            .and()
            .arePublic()
            .should(haveEffectivePropagation(Propagation.MANDATORY));

    // ---- Rule E: writers and stores depend only on what their role allows, and orchestrators reach stores only
    // through writers ----

    private static final DescribedPredicate<JavaClass> STORE = new DescribedPredicate<>("a @Store") {
        @Override
        public boolean test(JavaClass javaClass) {
            return javaClass.isAnnotatedWith(Store.class);
        }
    };

    private static final SliceAssignment ONE_SLICE_PER_STORE = new SliceAssignment() {
        @Override
        public SliceIdentifier getIdentifierOf(JavaClass javaClass) {
            return enclosingStoreOf(javaClass)
                    .map(store -> SliceIdentifier.of(store.getName()))
                    .orElse(SliceIdentifier.ignore());
        }

        @Override
        public String getDescription() {
            return "one slice per @Store";
        }
    };

    private static final List<Class<?>> FRAMEWORK_BEANS = List.of(ApplicationEventPublisher.class, CacheManager.class);

    private static final List<Class<?>> PURE_HELPER_BEANS = List.of(ObjectMapper.class);

    private static final DescribedPredicate<JavaClass> REPOSITORY = new DescribedPredicate<>("a repository") {
        @Override
        public boolean test(JavaClass javaClass) {
            return javaClass.isAssignableTo(Repository.class);
        }
    };

    static final ArchRule WRITER_DEPENDENCIES = classes()
            .that()
            .areAnnotatedWith(Writer.class)
            .should(dependOnNoBeanExcept(STORE.or(REPOSITORY)));

    @ArchTest
    static final ArchRule writers_depend_only_on_stores_repositories_and_pure_helpers = FreezingArchRule
            .freeze(WRITER_DEPENDENCIES);

    @ArchTest
    static final ArchRule stores_depend_only_on_stores_repositories_and_pure_helpers = classes()
            .that()
            .areAnnotatedWith(Store.class)
            .should(dependOnNoBeanExcept(STORE.or(REPOSITORY)));

    @ArchTest
    static final ArchRule stores_depend_on_each_other_without_cycles = slices()
            .assignedFrom(ONE_SLICE_PER_STORE)
            .should()
            .beFreeOfCycles();

    @ArchTest
    static final ArchRule only_writers_and_stores_depend_on_stores = noClasses()
            .that()
            .areNotAnnotatedWith(Writer.class)
            .and()
            .areNotAnnotatedWith(Store.class)
            .should()
            .dependOnClassesThat(STORE);

    // ---- Rule F: every component in a writer package is a writer ----

    static final ArchRule WRITER_PACKAGE_ROLES = classes()
            .that()
            .resideInAPackage("..service.writer..")
            .and()
            .areMetaAnnotatedWith(Component.class)
            .and()
            .areNotAnnotations()
            .should()
            .beAnnotatedWith(Writer.class);

    @ArchTest
    static final ArchRule writer_package_components_are_writers = FreezingArchRule.freeze(WRITER_PACKAGE_ROLES);

    // ---- Rule A and Rule D see the propagation Spring applies ----

    @ParameterizedTest
    @ValueSource(classes = {SpringTransactionalService.class, JakartaTransactionalService.class})
    void treatsAnOutsideTransactionMethodAsNotSupported_whenItsClassIsTransactional(Class<?> service) {
        // given
        JavaMethod method = new ClassFileImporter().importClass(service).getMethod("call");

        // when
        boolean notSupported = EFFECTIVELY_NOT_SUPPORTED.test(method);

        // then
        assertThat(notSupported).isTrue();
    }

    // ---- Rules C to F judge each role by its annotation ----

    @ParameterizedTest
    @MethodSource("forbiddenDependencies")
    void reportsTheDependency_whenARoleDependsOnWhatItsRoleForbids(ArchRule rule, List<Class<?>> fixtures,
            Class<?> forbidden) {
        // given
        JavaClasses imported = new ClassFileImporter().importClasses(fixtures);

        // when
        EvaluationResult result = rule.evaluate(imported);

        // then
        assertThat(result.getFailureReport().getDetails()).anyMatch(detail -> detail.contains(forbidden.getName()));
    }

    @Test
    void reportsOneViolation_whenAWriterRefersToTheSameBeanTwice() {
        // given
        JavaClasses imported = new ClassFileImporter()
                .importClasses(WriterReferringToAServiceTwice.class, AService.class);

        // when
        EvaluationResult result = WRITER_DEPENDENCIES.evaluate(imported);

        // then
        assertThat(result.getFailureReport().getDetails())
                .containsExactly(
                        WriterReferringToAServiceTwice.class.getName() + " depends on " + AService.class.getName());
    }

    @Test
    void acceptsTheWriter_whenItDependsOnStoresRepositoriesAndPureHelpers() {
        // given
        JavaClasses imported = new ClassFileImporter()
                .importClasses(WriterOnStoresRepositoriesAndHelpers.class, AStore.class, ARepository.class,
                        AHelperConfiguration.class);

        // when
        EvaluationResult result = WRITER_DEPENDENCIES.evaluate(imported);

        // then
        assertThat(result.hasViolation()).isFalse();
    }

    @Test
    void acceptsTheWriter_whenItImplementsAnInterface() {
        // given
        JavaClasses imported = new ClassFileImporter().importClasses(WriterBehindAnInterface.class, AWriterApi.class);

        // when
        EvaluationResult result = WRITER_DEPENDENCIES.evaluate(imported);

        // then
        assertThat(result.hasViolation()).isFalse();
    }

    @Test
    void acceptsTheStore_whenItDependsOnAnotherStore() {
        // given
        JavaClasses imported = new ClassFileImporter().importClasses(StoreOnAStore.class, AStore.class);

        // when
        EvaluationResult result = stores_depend_only_on_stores_repositories_and_pure_helpers.evaluate(imported);

        // then
        assertThat(result.hasViolation()).isFalse();
    }

    @Test
    void reportsNoCycle_whenOneStoreDependsOnAnother() {
        // given
        JavaClasses imported = new ClassFileImporter().importClasses(StoreOnAStore.class, AStore.class);

        // when
        EvaluationResult result = stores_depend_on_each_other_without_cycles.evaluate(imported);

        // then
        assertThat(result.hasViolation()).isFalse();
    }

    @Test
    void reportsTheCycle_whenTwoStoresDependOnEachOther() {
        // given
        JavaClasses imported = new ClassFileImporter().importClasses(StoreInACycle.class, OtherStoreInACycle.class);

        // when
        EvaluationResult result = stores_depend_on_each_other_without_cycles.evaluate(imported);

        // then
        assertThat(result.getFailureReport().getDetails())
                .anySatisfy(detail -> assertThat(detail)
                        .contains(StoreInACycle.class.getName(), OtherStoreInACycle.class.getName()));
    }

    @Test
    void reportsTheCycle_whenAStoreReachesItselfThroughANestedClass() {
        // given
        JavaClasses imported = new ClassFileImporter()
                .importClasses(StoreWithACallback.class, StoreWithACallback.Callback.class, StoreCalledBack.class);

        // when
        EvaluationResult result = stores_depend_on_each_other_without_cycles.evaluate(imported);

        // then
        assertThat(result.hasViolation()).isTrue();
    }

    @Test
    void reportsTheClass_whenAComponentInAWriterPackageLacksTheWriterRole() {
        // given
        JavaClasses imported = new ClassFileImporter().importClasses(ServiceInTheWriterPackage.class);

        // when
        EvaluationResult result = WRITER_PACKAGE_ROLES.evaluate(imported);

        // then
        assertThat(result.getFailureReport().getDetails())
                .singleElement()
                .asString()
                .contains(ServiceInTheWriterPackage.class.getName());
    }

    @Test
    void acceptsTheCall_whenAStoreCallsAModifyingMethod() {
        // given
        JavaClasses imported = new ClassFileImporter()
                .importClasses(StoreCallingAModifyingMethod.class, AModifyingRepository.class);

        // when
        EvaluationResult result = MODIFYING_CALLERS.evaluate(imported);

        // then
        assertThat(result.hasViolation()).isFalse();
    }

    @Test
    void reportsTheCall_whenAServiceCallsAModifyingMethod() {
        // given
        JavaClasses imported = new ClassFileImporter()
                .importClasses(ServiceCallingAModifyingMethod.class, AModifyingRepository.class);

        // when
        EvaluationResult result = MODIFYING_CALLERS.evaluate(imported);

        // then
        assertThat(result.getFailureReport().getDetails())
                .singleElement()
                .asString()
                .contains(ServiceCallingAModifyingMethod.class.getName());
    }

    @Test
    void reportsTheMethod_whenAStoreMethodOpensATransaction() {
        // given
        JavaClasses imported = new ClassFileImporter().importClasses(StoreOpeningATransaction.class);

        // when
        EvaluationResult result = store_methods_are_transactional_mandatory.evaluate(imported);

        // then
        assertThat(result.getFailureReport().getDetails()).singleElement().asString().contains("REQUIRED");
    }

    @Test
    void acceptsTheWriterMethod_whenItTakesTheRoleDefault() {
        // given
        JavaClasses imported = new ClassFileImporter().importClasses(AWriter.class);

        // when
        EvaluationResult result = WRITER_PROPAGATION.evaluate(imported);

        // then
        assertThat(result.hasViolation()).isFalse();
    }

    @Test
    void acceptsTheStoreMethod_whenItTakesTheRoleDefault() {
        // given
        JavaClasses imported = new ClassFileImporter().importClasses(AStore.class);

        // when
        EvaluationResult result = store_methods_are_transactional_mandatory.evaluate(imported);

        // then
        assertThat(result.hasViolation()).isFalse();
    }

    // ── Role fixtures ─────────────────────────────────────────────────────────
    // Abstract, so component scanning in the Spring tests passes over them.

    @Service
    abstract static class AService {
    }

    interface AServiceApi {
    }

    @Service
    abstract static class AServiceImpl implements AServiceApi {
    }

    @Writer
    abstract static class AWriter {

        public void write() {
            // only its annotations are read
        }
    }

    @Store
    abstract static class AStore {

        public void step() {
            // only its annotations are read
        }
    }

    interface ARepository extends Repository<Object, UUID> {
    }

    @Writer
    abstract static class WriterOnAService {
        AService service;
    }

    @Writer
    abstract static class WriterReferringToAServiceTwice {
        AService service;

        WriterReferringToAServiceTwice(AService service) {
            this.service = service;
        }
    }

    @Writer
    abstract static class WriterOnAServiceApi {
        AServiceApi service;
    }

    @Writer
    abstract static class WriterOnAWriter {
        AWriter writer;
    }

    @Writer
    abstract static class WriterOnTheEventPublisher {
        ApplicationEventPublisher publisher;
    }

    interface AClient {
    }

    abstract static class AClientConfiguration {

        @Bean
        abstract AClient client();
    }

    @Writer
    abstract static class WriterOnABeanClient {
        AClient client;
    }

    abstract static class AHelperConfiguration {

        @Bean
        abstract ObjectMapper mapper();
    }

    @Writer
    abstract static class WriterOnStoresRepositoriesAndHelpers {
        AStore store;
        ARepository repository;
        ObjectMapper mapper;
        EntityManager entityManager;
    }

    interface AWriterApi {
    }

    @Writer
    abstract static class WriterBehindAnInterface implements AWriterApi {
    }

    @Store
    abstract static class StoreOnAStore {
        AStore store;
    }

    @Store
    abstract static class StoreInACycle {
        OtherStoreInACycle other;
    }

    @Store
    abstract static class OtherStoreInACycle {
        StoreInACycle other;
    }

    @Store
    abstract static class StoreWithACallback {

        abstract static class Callback {
            StoreCalledBack target;
        }
    }

    @Store
    abstract static class StoreCalledBack {
        StoreWithACallback caller;
    }

    @Store
    abstract static class StoreOnARepositoryAndAService {
        ARepository repository;
        AService service;
    }

    @Service
    abstract static class ServiceOnAStore {
        AStore store;
    }

    interface AModifyingRepository extends Repository<Object, UUID> {

        @Modifying
        @Query("DELETE FROM Object")
        int purge();
    }

    @Store
    abstract static class StoreCallingAModifyingMethod {
        AModifyingRepository repository;

        public int purge() {
            return repository.purge();
        }
    }

    @Service
    abstract static class ServiceCallingAModifyingMethod {
        AModifyingRepository repository;

        public int purge() {
            return repository.purge();
        }
    }

    @Store
    abstract static class StoreOpeningATransaction {

        @Transactional
        public void step() {
            // only its annotations are read
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Arguments> forbiddenDependencies() {
        return Stream
                .of(arguments(named("a writer on a service", WRITER_DEPENDENCIES),
                        List.of(WriterOnAService.class, AService.class), AService.class),
                        arguments(named("a writer on a service's interface", WRITER_DEPENDENCIES),
                                List.of(WriterOnAServiceApi.class, AServiceApi.class, AServiceImpl.class),
                                AServiceApi.class),
                        arguments(named("a writer on another writer", WRITER_DEPENDENCIES),
                                List.of(WriterOnAWriter.class, AWriter.class), AWriter.class),
                        arguments(named("a writer on a client a @Bean method registers", WRITER_DEPENDENCIES),
                                List.of(WriterOnABeanClient.class, AClient.class, AClientConfiguration.class),
                                AClient.class),
                        arguments(named("a writer on the event publisher", WRITER_DEPENDENCIES),
                                List.of(WriterOnTheEventPublisher.class), ApplicationEventPublisher.class),
                        arguments(
                                named("a store on a service",
                                        stores_depend_only_on_stores_repositories_and_pure_helpers),
                                List.of(StoreOnARepositoryAndAService.class, ARepository.class, AService.class),
                                AService.class),
                        arguments(named("a service on a store", only_writers_and_stores_depend_on_stores),
                                List.of(ServiceOnAStore.class, AStore.class), AStore.class));
    }

    private static ArchCondition<JavaMethod> haveEffectivePropagation(Propagation expected) {
        return new ArchCondition<>("be effectively @Transactional(" + expected + ")") {
            @Override
            public void check(JavaMethod method, ConditionEvents events) {
                Propagation propagation = effectivePropagation(method);
                if (propagation != expected) {
                    events
                            .add(SimpleConditionEvent
                                    .violated(method, method.getFullName() + " has propagation " + propagation
                                            + " where its role requires " + expected));
                }
            }
        };
    }

    /** Each bean is one violation, so a freeze changes only when a dependency appears or goes. */
    private static ArchCondition<JavaClass> dependOnNoBeanExcept(DescribedPredicate<JavaClass> allowed) {
        return new ArchCondition<>("depend on no Spring bean other than " + allowed.getDescription()) {
            @Override
            public void check(JavaClass javaClass, ConditionEvents events) {
                javaClass
                        .getDirectDependenciesFromSelf()
                        .stream()
                        .map(dependency -> dependency.getTargetClass().getBaseComponentType())
                        .distinct()
                        .filter(target -> isBean(target) && !allowed.test(target)
                                && !javaClass.isAssignableTo(target.getName()))
                        .forEach(target -> events
                                .add(SimpleConditionEvent
                                        .violated(javaClass, javaClass.getName() + " depends on " + target.getName())));
            }
        };
    }

    private static boolean isBean(JavaClass javaClass) {
        if (javaClass.isAnnotation() || PURE_HELPER_BEANS.stream().anyMatch(javaClass::isEquivalentTo)) {
            return false;
        }
        return isComponent(javaClass)
                || javaClass.isInterface()
                        && javaClass.getAllSubclasses().stream().anyMatch(TransactionalBoundaryArchTest::isComponent)
                || isBeanMethodResult(javaClass) || FRAMEWORK_BEANS.stream().anyMatch(javaClass::isAssignableTo);
    }

    /** The class itself when it is a store, or the store it is nested in. */
    private static Optional<JavaClass> enclosingStoreOf(JavaClass javaClass) {
        Optional<JavaClass> candidate = Optional.of(javaClass);
        while (candidate.isPresent() && !STORE.test(candidate.get())) {
            candidate = candidate.get().getEnclosingClass();
        }
        return candidate;
    }

    private static boolean isBeanMethodResult(JavaClass javaClass) {
        return javaClass
                .getMethodsWithReturnTypeOfSelf()
                .stream()
                .anyMatch(method -> method.isAnnotatedWith(Bean.class));
    }

    private static boolean isComponent(JavaClass javaClass) {
        return javaClass.isMetaAnnotatedWith(Component.class);
    }

    private static Propagation effectivePropagation(JavaMethod method) {
        return propagationOf(method).or(() -> propagationOf(method.getOwner())).orElse(null);
    }

    /** Spring honours both its own and Jakarta's {@code @Transactional}, Spring's first, as it reads them. */
    private static Optional<Propagation> propagationOf(HasAnnotations<?> element) {
        return transactionalOf(element, Transactional.class)
                .map(Transactional::propagation)
                .or(() -> transactionalOf(element, jakarta.transaction.Transactional.class)
                        .map(transactional -> Propagation.valueOf(transactional.value().name())));
    }

    /**
     * Spring also honours a {@code @Transactional} placed on a composed annotation such as {@code @OutsideTransaction}.
     */
    private static <A extends Annotation> Optional<A> transactionalOf(HasAnnotations<?> element, Class<A> type) {
        if (element.isAnnotatedWith(type)) {
            return Optional.of(element.getAnnotationOfType(type));
        }
        return element
                .getAnnotations()
                .stream()
                .map(JavaAnnotation::getRawType)
                .filter(annotationType -> annotationType.isAnnotatedWith(type))
                .map(annotationType -> annotationType.getAnnotationOfType(type))
                .findFirst();
    }

    @Transactional
    static class SpringTransactionalService {

        @OutsideTransaction
        public void call() {
            // only its annotations are read
        }
    }

    @jakarta.transaction.Transactional
    static class JakartaTransactionalService {

        @OutsideTransaction
        public void call() {
            // only its annotations are read
        }
    }
}
