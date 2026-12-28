package com.otilm.core.architecture;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.core.aop.OutsideTransaction;
import com.otilm.core.architecture.service.writer.ServiceInTheWriterPackage;
import com.otilm.core.dao.entity.Audited;
import com.otilm.core.dao.entity.ComplianceSubject;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.Secret;
import com.otilm.core.events.transaction.AfterCommit;
import com.otilm.core.events.transaction.TransactionHandler;
import com.otilm.core.service.store.Store;
import com.otilm.core.service.writer.Writer;
import com.tngtech.archunit.base.DescribedPredicate;
import com.tngtech.archunit.core.domain.JavaAnnotation;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.domain.JavaCodeUnitAccess;
import com.tngtech.archunit.core.domain.JavaMethod;
import com.tngtech.archunit.core.domain.JavaMethodCall;
import com.tngtech.archunit.core.domain.JavaModifier;
import com.tngtech.archunit.core.domain.JavaParameter;
import com.tngtech.archunit.core.domain.JavaType;
import com.tngtech.archunit.core.domain.properties.HasAnnotations;
import com.tngtech.archunit.core.domain.properties.HasParameterTypes;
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
import jakarta.persistence.Entity;
import jakarta.persistence.EntityManager;
import jakarta.persistence.MappedSuperclass;
import java.io.IOException;
import java.lang.annotation.Annotation;
import java.lang.reflect.Method;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.IntSupplier;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.hibernate.Session;
import org.hibernate.query.MutationQuery;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.cache.CacheManager;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.data.jpa.domain.DeleteSpecification;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.Repository;
import org.springframework.stereotype.Component;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.AnnotationTransactionAttributeSource;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.transaction.interceptor.TransactionAttribute;
import org.springframework.transaction.interceptor.TransactionAttributeSource;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.ClassUtils;

import static com.tngtech.archunit.core.domain.JavaClass.Predicates.belongToAnyOf;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.methods;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noMethods;
import static com.tngtech.archunit.library.dependencies.SlicesRuleDefinition.slices;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Named.named;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.Mockito.mock;

/**
 * Checks that every class keeps to its transactional role, one lettered rule per section below. A frozen rule passes
 * only while its store in {@code archunit_store} lists exactly the violations in the code.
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
                    method
                            .getAccessesToSelf()
                            .stream()
                            .map(JavaCodeUnitAccess::getOriginOwner)
                            .filter(ORCHESTRATOR)
                            .map(caller -> namedClassOf(caller).getName())
                            .distinct()
                            .forEach(caller -> events
                                    .add(SimpleConditionEvent
                                            .violated(method,
                                                    caller + " calls @Modifying "
                                                            + withParameterTypes(method.getOwner().getSimpleName() + "."
                                                                    + method.getName(), method)
                                                            + " from neither a @Writer nor a @Store")));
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

    private static final TransactionAttributeSource TRANSACTION_ATTRIBUTES = new AnnotationTransactionAttributeSource();

    /**
     * {@code @Writer} rolls back on every exception, but a method's own {@code @Transactional} replaces that setting.
     * Such a method would commit the work of a failed call.
     */
    static final ArchRule WRITER_ROLLBACK = classes()
            .that()
            .areAnnotatedWith(Writer.class)
            .should(haveNone("method that commits on a checked exception it declares",
                    TransactionalBoundaryArchTest::commitsOnCheckedExceptionOf));

    @ArchTest
    static final ArchRule writers_roll_back_on_checked_exceptions = WRITER_ROLLBACK;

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

    private static final DescribedPredicate<JavaClass> ORCHESTRATOR = new DescribedPredicate<>(
            "are neither a @Writer nor a @Store") {
        @Override
        public boolean test(JavaClass javaClass) {
            return enclosing(javaClass, role -> role.isAnnotatedWith(Writer.class) || STORE.test(role)).isEmpty();
        }
    };

    private static final SliceAssignment ONE_SLICE_PER_STORE = new SliceAssignment() {
        @Override
        public SliceIdentifier getIdentifierOf(JavaClass javaClass) {
            return enclosing(javaClass, STORE)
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

    // ---- Rule G: only a writer starts a write transaction ----

    static final ArchRule WRITE_TRANSACTIONS = classes()
            .that(ORCHESTRATOR)
            .and()
            .areNotAnnotations()
            .should(haveNone("@Transactional that is neither readOnly nor NOT_SUPPORTED",
                    TransactionalBoundaryArchTest::writeTransactionsOf));

    @ArchTest
    static final ArchRule only_writers_and_stores_carry_a_write_transaction = FreezingArchRule
            .freeze(WRITE_TRANSACTIONS);

    private static final List<Class<?>> TRANSACTION_API = List
            .of(PlatformTransactionManager.class, TransactionOperations.class, TransactionHandler.class);

    /** Writers are judged too: their transaction comes from {@code @Writer}. */
    static final ArchRule HAND_OPENED_TRANSACTIONS = classes()
            .should(haveNone("dependency on an API that opens a transaction by hand",
                    TransactionalBoundaryArchTest::transactionApiUsesOf));

    @ArchTest
    static final ArchRule no_class_opens_a_transaction_by_hand = FreezingArchRule.freeze(HAND_OPENED_TRANSACTIONS);

    // ---- Rule H: only writers and stores write through a repository or an EntityManager ----
    // Calls to @Modifying methods belong to Rule C.

    private static final Pattern REPOSITORY_WRITE = Pattern.compile("(save|update|bulkUpdate|delete|remove|flush).*");

    private static final Set<String> ENTITY_MANAGER_WRITES = Set.of("persist", "merge", "remove", "flush");

    static final ArchRule WRITES = classes()
            .that(ORCHESTRATOR)
            .and()
            .resideOutsideOfPackage("..dao.repository..")
            .should(haveNone("write through a repository or an EntityManager",
                    TransactionalBoundaryArchTest::writesOf));

    @ArchTest
    static final ArchRule only_writers_and_stores_write = FreezingArchRule.freeze(WRITES);

    // ---- Rule I: values cross the writer boundary ----

    private static final String ENTITY_PACKAGE = Secret.class.getPackageName();

    private static final DescribedPredicate<JavaClass> ENTITY = new DescribedPredicate<>("an entity") {
        @Override
        public boolean test(JavaClass javaClass) {
            return javaClass.isAnnotatedWith(Entity.class) || javaClass.isAnnotatedWith(MappedSuperclass.class)
                    || isEntityInterface(javaClass);
        }
    };

    static final ArchRule WRITER_SIGNATURES = classes()
            .that()
            .areAnnotatedWith(Writer.class)
            .should(haveNone("entity in the signature of a public method",
                    TransactionalBoundaryArchTest::entitiesInSignaturesOf));

    @ArchTest
    static final ArchRule writers_take_and_return_values = FreezingArchRule.freeze(WRITER_SIGNATURES);

    // ---- Rule J: a transactional listener also runs when its event is published outside a transaction ----
    // Spring drops the event otherwise.

    static final ArchRule LISTENER_FALLBACK = classes()
            .should(haveNone("@TransactionalEventListener without fallbackExecution = true",
                    TransactionalBoundaryArchTest::listenersWithoutFallbackOf));

    @ArchTest
    static final ArchRule transactional_listeners_run_without_a_transaction = FreezingArchRule
            .freeze(LISTENER_FALLBACK);

    static final ArchRule SYNCHRONIZATIONS = classes()
            .that()
            .doNotBelongToAnyOf(AfterCommit.class)
            .should(haveNone("transaction synchronization of its own",
                    TransactionalBoundaryArchTest::synchronizationsRegisteredBy));

    @ArchTest
    static final ArchRule only_the_after_commit_port_registers_a_synchronization = SYNCHRONIZATIONS;

    // ---- Rule K: only writers and stores call entity setters ----
    // Hibernate writes a changed managed entity at the next flush. Rule H cannot see that write.

    private static final Pattern SETTER = Pattern.compile("set[A-Z].*");

    static final ArchRule ENTITY_CHANGES = classes()
            .that(ORCHESTRATOR)
            .and(DescribedPredicate.not(ENTITY))
            .should(haveNone("call to an entity setter", TransactionalBoundaryArchTest::entitySettersCalledBy));

    @ArchTest
    static final ArchRule only_writers_and_stores_call_entity_setters = FreezingArchRule.freeze(ENTITY_CHANGES);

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

    // ---- Rules C to K, each checked on small fixtures ----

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
    void acceptsTheCall_whenAClassInsideAStoreCallsAModifyingMethod() {
        // given
        JavaClasses imported = new ClassFileImporter()
                .importClasses(StoreModifyingInACallback.class, StoreModifyingInACallback.Callback.class,
                        AModifyingRepository.class);

        // when
        EvaluationResult result = MODIFYING_CALLERS.evaluate(imported);

        // then
        assertThat(result.hasViolation()).isFalse();
    }

    @ParameterizedTest
    @ValueSource(classes = {ServiceCallingAModifyingMethod.class, ServiceReferringToAModifyingMethod.class})
    void reportsTheCallerOnce_whenAServiceUsesAModifyingMethod(Class<?> service) {
        // given
        JavaClasses imported = new ClassFileImporter().importClasses(service, AModifyingRepository.class);

        // when
        EvaluationResult result = MODIFYING_CALLERS.evaluate(imported);

        // then
        assertThat(result.getFailureReport().getDetails()).singleElement().asString().contains(service.getName());
    }

    @Test
    void reportsEachOverload_whenAServiceCallsTwoModifyingOverloads() {
        // given
        JavaClasses imported = new ClassFileImporter()
                .importClasses(ServiceCallingTwoModifyingOverloads.class, AModifyingRepository.class);

        // when
        EvaluationResult result = MODIFYING_CALLERS.evaluate(imported);

        // then
        assertThat(result.getFailureReport().getDetails())
                .hasSize(2)
                .anyMatch(detail -> detail.contains("AModifyingRepository.purge() "))
                .anyMatch(detail -> detail.contains("AModifyingRepository.purge(UUID) "));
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

    @ParameterizedTest
    @MethodSource("violations")
    void reportsEachViolationOnce_whenAClassBreaksTheRule(ArchRule rule, Class<?> fixture, List<String> expected) {
        // given
        JavaClasses imported = withNestedClasses(fixture);

        // when
        EvaluationResult result = rule.evaluate(imported);

        // then
        assertThat(result.getFailureReport().getDetails())
                .containsExactlyInAnyOrderElementsOf(
                        expected.stream().map(violation -> fixture.getName() + violation).toList());
    }

    @ParameterizedTest
    @MethodSource("allowedClasses")
    void acceptsTheClass_whenItKeepsTheRule(ArchRule rule, Class<?> fixture) {
        // given
        JavaClasses imported = withNestedClasses(fixture);

        // when
        EvaluationResult result = rule.allowEmptyShould(true).evaluate(imported);

        // then
        assertThat(result.getFailureReport().getDetails()).isEmpty();
    }

    /** Importing a package is slow, so the parameterized tests share one import. */
    private static final JavaClasses FIXTURE_PACKAGES = new ClassFileImporter()
            .importPackagesOf(TransactionalBoundaryArchTest.class, Writer.class, Secret.class);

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

        @Modifying
        @Query("DELETE FROM Object")
        int purge(UUID uuid);
    }

    @Store
    abstract static class StoreCallingAModifyingMethod {
        AModifyingRepository repository;

        public int purge() {
            return repository.purge();
        }
    }

    @Store
    abstract static class StoreModifyingInACallback {

        abstract static class Callback {
            AModifyingRepository repository;

            int purge() {
                return repository.purge();
            }
        }
    }

    @Service
    abstract static class ServiceCallingAModifyingMethod {
        AModifyingRepository repository;

        public int purgeTwice() {
            return repository.purge() + repository.purge();
        }
    }

    @Service
    abstract static class ServiceCallingTwoModifyingOverloads {
        AModifyingRepository repository;

        public int purgeBoth(UUID uuid) {
            return repository.purge() + repository.purge(uuid);
        }
    }

    @Store
    abstract static class StoreOpeningATransaction {

        @Transactional
        public void step() {
            // only its annotations are read
        }
    }

    @Service
    @Transactional
    abstract static class ServiceWithWriteTransactions {

        @Transactional(readOnly = true)
        public void read() {
            // only its annotations are read
        }

        @Transactional(propagation = Propagation.SUPPORTS)
        public void join() {
            // only its annotations are read
        }

        @jakarta.transaction.Transactional
        public void write() {
            // only its annotations are read
        }
    }

    @Service
    @Transactional(readOnly = true)
    abstract static class ServiceWithoutWriteTransactions {

        @OutsideTransaction
        public void callOut() {
            // only its annotations are read
        }

        @Transactional(propagation = Propagation.NOT_SUPPORTED)
        public void suspend() {
            // only its annotations are read
        }

        @Transactional(propagation = Propagation.SUPPORTS, readOnly = true)
        public void join() {
            // only its annotations are read
        }
    }

    @Writer
    abstract static class WriterOpeningTransactionsByHand {
        TransactionTemplate template;
        PlatformTransactionManager manager;
        TransactionHandler handler;

        void useTheTemplateAgain() {
            template.executeWithoutResult(status -> handler.runInNewTransaction(() -> manager.commit(status)));
        }
    }

    interface AWrittenRepository extends JpaRepository<Secret, UUID>, JpaSpecificationExecutor<Secret> {

        void removeByName(String name);

        void bulkUpdateNames(String name);
    }

    @Service
    abstract static class ServiceWriting {
        AWrittenRepository repository;
        AModifyingRepository modifying;
        EntityManager entityManager;

        void write(Secret secret) {
            repository.findAll();
            repository.save(secret);
            repository.save(secret);
            repository.deleteAll();
            repository.deleteAll(List.of(secret));
            repository.update((root, update, builder) -> null);
            Optional.<DeleteSpecification<Secret>>of((root, delete, builder) -> null).ifPresent(repository::delete);
            repository.removeByName("a name");
            repository.bulkUpdateNames("a name");
            modifying.purge();
            Optional.of(secret).ifPresent(entityManager::persist);
            entityManager.merge(secret);
            entityManager.remove(secret);
            entityManager.createQuery("DELETE FROM Secret").executeUpdate();
            entityManager.unwrap(Session.class).createMutationQuery("DELETE FROM Secret").executeUpdate();
        }

        TransactionSynchronization flushBeforeCommit() {
            return new TransactionSynchronization() {
                @Override
                public void beforeCommit(boolean readOnly) {
                    entityManager.flush();
                }
            };
        }
    }

    @Writer
    abstract static class WriterWriting {
        AWrittenRepository repository;

        TransactionSynchronization flushBeforeCommit() {
            return new TransactionSynchronization() {
                @Override
                public void beforeCommit(boolean readOnly) {
                    repository.flush();
                }
            };
        }
    }

    @Service
    abstract static class ServiceReferringToAModifyingMethod {
        AModifyingRepository repository;

        IntSupplier purge() {
            return repository::purge;
        }
    }

    @Writer
    abstract static class WriterPassingEntities {

        public abstract Secret create(List<Secret> secrets);

        public abstract void update(Secret[] secrets, UUID uuid);

        public abstract void audit(Audited mappedSuperclass);

        public abstract void check(ComplianceSubject entityInterface);

        abstract void internalStep(Secret secret);
    }

    interface ASecretSource {

        Secret load(UUID uuid);
    }

    @Writer
    abstract static class WriterInheritingAnEntityMethod implements ASecretSource {
    }

    @Writer
    abstract static class WriterPassingValues {

        public abstract Optional<UUID> create(List<String> names);
    }

    abstract static class ListenerWithoutFallback {

        @TransactionalEventListener
        abstract void on(String event);
    }

    abstract static class ListenerWithFallback {

        @TransactionalEventListener(fallbackExecution = true)
        abstract void on(String event);
    }

    @Writer
    abstract static class WriterRollingBack {

        public abstract void write() throws IOException;

        @Transactional(propagation = Propagation.REQUIRES_NEW, rollbackFor = Exception.class)
        public abstract void writeAlone() throws IOException;

        @Transactional(propagation = Propagation.REQUIRES_NEW)
        public abstract void writeWithoutCheckedException() throws IllegalStateException;
    }

    @Writer
    abstract static class WriterCommittingOnAFailure {

        @Transactional(propagation = Propagation.REQUIRES_NEW)
        public abstract void write() throws IOException;
    }

    @Writer
    abstract static class WriterInheritingAMethodThatCommits extends WriterCommittingOnAFailure {
    }

    @Writer
    abstract static class WriterWithAJakartaTransaction {

        @jakarta.transaction.Transactional
        public abstract void write() throws IOException;
    }

    @Writer
    abstract static class WriterExemptingAFailure {

        @Transactional(rollbackFor = Exception.class, noRollbackFor = IOException.class)
        public abstract void write() throws IOException;
    }

    abstract static class ServiceRegisteringASynchronization {

        void register(TransactionSynchronization synchronization) {
            TransactionSynchronizationManager.registerSynchronization(synchronization);
        }
    }

    @Service
    abstract static class ServiceChangingAnEntity {

        void rename(Secret secret) {
            secret.setName("a name");
            secret.setName("another name");
        }

        void changeThroughASupertype(Audited mappedSuperclass, ComplianceSubject entityInterface) {
            mappedSuperclass.setCreated(null);
            entityInterface.setComplianceResult(null);
        }

        Consumer<String> describe(Secret secret) {
            return secret::setDescription;
        }
    }

    @Writer
    abstract static class WriterChangingAnEntity {

        void rename(Secret secret) {
            secret.setName("a name");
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

    private static JavaClasses withNestedClasses(Class<?> fixture) {
        return FIXTURE_PACKAGES.that(belongToAnyOf(fixture, AModifyingRepository.class));
    }

    private static Stream<Arguments> violations() {
        return Stream
                .of(arguments(named("write transactions on a service", WRITE_TRANSACTIONS),
                        ServiceWithWriteTransactions.class,
                        List
                                .of(" carries a write @Transactional", ".join carries a write @Transactional",
                                        ".write carries a write @Transactional")),
                        arguments(named("transactions a writer opens by hand", HAND_OPENED_TRANSACTIONS),
                                WriterOpeningTransactionsByHand.class,
                                List
                                        .of(" uses TransactionTemplate", " uses PlatformTransactionManager",
                                                " uses TransactionHandler")),
                        arguments(named("a writer whose own annotation drops the rollback rule", WRITER_ROLLBACK),
                                WriterCommittingOnAFailure.class, List.of(".write commits on IOException")),
                        arguments(named("a writer that inherits a committing method", WRITER_ROLLBACK),
                                WriterInheritingAMethodThatCommits.class, List.of(".write commits on IOException")),
                        arguments(named("a writer on Jakarta's rollback rule", WRITER_ROLLBACK),
                                WriterWithAJakartaTransaction.class, List.of(".write commits on IOException")),
                        arguments(named("a writer that exempts a checked exception", WRITER_ROLLBACK),
                                WriterExemptingAFailure.class, List.of(".write commits on IOException")),
                        arguments(named("a synchronization a service registers", SYNCHRONIZATIONS),
                                ServiceRegisteringASynchronization.class,
                                List.of(" registers a transaction synchronization")),
                        arguments(named("writes from a service", WRITES), ServiceWriting.class,
                                List
                                        .of(" writes through AWrittenRepository.save(Object)",
                                                " writes through AWrittenRepository.deleteAll()",
                                                " writes through AWrittenRepository.deleteAll(Iterable)",
                                                " writes through AWrittenRepository.update(UpdateSpecification)",
                                                " writes through JpaSpecificationExecutor.delete(DeleteSpecification)",
                                                " writes through AWrittenRepository.removeByName(String)",
                                                " writes through AWrittenRepository.bulkUpdateNames(String)",
                                                " writes through EntityManager.persist(Object)",
                                                " writes through EntityManager.merge(Object)",
                                                " writes through EntityManager.remove(Object)",
                                                " writes through EntityManager.flush()",
                                                " writes through Query.executeUpdate()",
                                                " writes through MutationQuery.executeUpdate()")),
                        arguments(named("entities crossing a writer's boundary", WRITER_SIGNATURES),
                                WriterPassingEntities.class,
                                List
                                        .of(".create takes Secret", ".create returns Secret", ".update takes Secret",
                                                ".audit takes Audited", ".check takes ComplianceSubject")),
                        arguments(named("an entity in a method a writer inherits", WRITER_SIGNATURES),
                                WriterInheritingAnEntityMethod.class, List.of(".load returns Secret")),
                        arguments(named("a listener without a fallback", LISTENER_FALLBACK),
                                ListenerWithoutFallback.class,
                                List.of(".on drops its event when no transaction is active")),
                        arguments(named("entity setters called from a service", ENTITY_CHANGES),
                                ServiceChangingAnEntity.class,
                                List
                                        .of(" calls Secret.setName", " calls Secret.setDescription",
                                                " calls Audited.setCreated",
                                                " calls ComplianceSubject.setComplianceResult")));
    }

    private static Stream<Arguments> allowedClasses() {
        return Stream
                .of(arguments(named("a service that reads or calls out", WRITE_TRANSACTIONS),
                        ServiceWithoutWriteTransactions.class),
                        arguments(named("a writer's own transaction", WRITE_TRANSACTIONS), AWriter.class),
                        arguments(named("the role annotation itself", WRITE_TRANSACTIONS), Writer.class),
                        arguments(named("a write from a class inside a writer", WRITES), WriterWriting.class),
                        arguments(named("values crossing a writer's boundary", WRITER_SIGNATURES),
                                WriterPassingValues.class),
                        arguments(named("a listener with a fallback", LISTENER_FALLBACK), ListenerWithFallback.class),
                        arguments(named("a writer on the role's rollback rule", WRITER_ROLLBACK),
                                WriterRollingBack.class),
                        arguments(named("the after-commit port", SYNCHRONIZATIONS), AfterCommit.class),
                        arguments(named("an entity setter called from a writer", ENTITY_CHANGES),
                                WriterChangingAnEntity.class),
                        arguments(named("a setter an entity calls on itself", ENTITY_CHANGES),
                                CryptographicKeyItem.class));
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

    /** Repeats count once, so a freeze changes only when a class starts or stops doing something. */
    private static ArchCondition<JavaClass> haveNone(String description,
            Function<JavaClass, Stream<String>> violations) {
        return new ArchCondition<>("have no " + description) {
            @Override
            public void check(JavaClass javaClass, ConditionEvents events) {
                violations
                        .apply(javaClass)
                        .distinct()
                        .forEach(violation -> events.add(SimpleConditionEvent.violated(javaClass, violation)));
            }
        };
    }

    private static Stream<String> writeTransactionsOf(JavaClass javaClass) {
        Stream<String> onTheClass = carriesWriteTransaction(javaClass)
                ? Stream.of(javaClass.getName())
                : Stream.empty();
        Stream<String> onMethods = javaClass
                .getMethods()
                .stream()
                .filter(TransactionalBoundaryArchTest::carriesWriteTransaction)
                .map(TransactionalBoundaryArchTest::nameOf);
        return Stream.concat(onTheClass, onMethods).map(place -> place + " carries a write @Transactional");
    }

    private static Stream<String> transactionApiUsesOf(JavaClass javaClass) {
        return javaClass
                .getDirectDependenciesFromSelf()
                .stream()
                .map(dependency -> dependency.getTargetClass().getBaseComponentType())
                .filter(target -> TRANSACTION_API.stream().anyMatch(target::isAssignableTo))
                .map(api -> namedClassOf(javaClass).getName() + " uses " + api.getSimpleName());
    }

    private static Stream<String> writesOf(JavaClass javaClass) {
        return javaClass
                .getCodeUnitAccessesFromSelf()
                .stream()
                .filter(TransactionalBoundaryArchTest::isWrite)
                .map(access -> namedClassOf(javaClass).getName() + " writes through "
                        + withParameterTypes(targetOf(access), access.getTarget()));
    }

    private static Stream<String> entitiesInSignaturesOf(JavaClass writer) {
        return writer
                .getAllMethods()
                .stream()
                .filter(method -> method.getModifiers().contains(JavaModifier.PUBLIC))
                .flatMap(method -> Stream
                        .concat(method
                                .getParameters()
                                .stream()
                                .map(JavaParameter::getType)
                                .flatMap(TransactionalBoundaryArchTest::entitiesIn)
                                .map(entity -> nameOf(writer, method) + " takes " + entity.getSimpleName()),
                                entitiesIn(method.getReturnType())
                                        .map(entity -> nameOf(writer, method) + " returns " + entity.getSimpleName())));
    }

    private static Stream<String> listenersWithoutFallbackOf(JavaClass javaClass) {
        return javaClass
                .getMethods()
                .stream()
                .filter(method -> method.isAnnotatedWith(TransactionalEventListener.class))
                .filter(method -> !method.getAnnotationOfType(TransactionalEventListener.class).fallbackExecution())
                .map(method -> nameOf(method) + " drops its event when no transaction is active");
    }

    private static Stream<String> synchronizationsRegisteredBy(JavaClass javaClass) {
        return javaClass
                .getCodeUnitAccessesFromSelf()
                .stream()
                .filter(access -> access.getTargetOwner().isEquivalentTo(TransactionSynchronizationManager.class)
                        && access.getName().equals("registerSynchronization"))
                .map(access -> namedClassOf(javaClass).getName() + " registers a transaction synchronization");
    }

    private static Stream<String> commitsOnCheckedExceptionOf(JavaClass writer) {
        return writer
                .getAllMethods()
                .stream()
                .filter(method -> method.getModifiers().contains(JavaModifier.PUBLIC))
                .filter(method -> !method.getOwner().isEquivalentTo(Object.class))
                .filter(method -> !isOverriddenIn(writer, method))
                .flatMap(method -> method
                        .getExceptionTypes()
                        .stream()
                        .filter(TransactionalBoundaryArchTest::isChecked)
                        .filter(exception -> !rollsBackOn(writer, method, exception))
                        .map(exception -> nameOf(writer, method) + " commits on " + exception.getSimpleName()));
    }

    private static boolean isOverriddenIn(JavaClass writer, JavaMethod method) {
        Method declared = method.reflect();
        return !ClassUtils.getMostSpecificMethod(declared, writer.reflect()).equals(declared);
    }

    private static boolean isChecked(JavaClass exception) {
        return !exception.isAssignableTo(RuntimeException.class) && !exception.isAssignableTo(Error.class);
    }

    /** Spring itself picks the annotation and the rollback rule that win. */
    private static boolean rollsBackOn(JavaClass writer, JavaMethod method, JavaClass exception) {
        TransactionAttribute attribute = TRANSACTION_ATTRIBUTES
                .getTransactionAttribute(method.reflect(), writer.reflect());
        return attribute != null && attribute.rollbackOn((Throwable) mock(exception.reflect()));
    }

    private static Stream<String> entitySettersCalledBy(JavaClass javaClass) {
        return javaClass
                .getCodeUnitAccessesFromSelf()
                .stream()
                .filter(access -> ENTITY.test(access.getTargetOwner()) && SETTER.matcher(access.getName()).matches())
                .map(access -> namedClassOf(javaClass).getName() + " calls " + targetOf(access));
    }

    private static boolean carriesWriteTransaction(HasAnnotations<?> element) {
        boolean readOnly = transactionalOf(element, Transactional.class).map(Transactional::readOnly).orElse(false);
        return !readOnly
                && propagationOf(element).filter(propagation -> propagation != Propagation.NOT_SUPPORTED).isPresent();
    }

    private static boolean isWrite(JavaCodeUnitAccess<?> access) {
        JavaClass owner = access.getTargetOwner();
        String name = access.getName();
        if (owner.isAssignableTo(Repository.class) || owner.isAssignableTo(JpaSpecificationExecutor.class)) {
            return REPOSITORY_WRITE.matcher(name).matches() && !isModifying(access);
        }
        return owner.isAssignableTo(EntityManager.class) && ENTITY_MANAGER_WRITES.contains(name)
                || (owner.isAssignableTo(jakarta.persistence.Query.class) || owner.isAssignableTo(MutationQuery.class))
                        && name.equals("executeUpdate");
    }

    private static boolean isModifying(JavaCodeUnitAccess<?> access) {
        return access.getTarget().resolveMember().filter(member -> member.isAnnotatedWith(Modifying.class)).isPresent();
    }

    private static boolean isEntityInterface(JavaClass javaClass) {
        return javaClass.isInterface() && javaClass.getPackageName().startsWith(ENTITY_PACKAGE);
    }

    private static Stream<JavaClass> entitiesIn(JavaType type) {
        return type.getAllInvolvedRawTypes().stream().map(JavaClass::getBaseComponentType).filter(ENTITY);
    }

    /** The compiler numbers anonymous classes, so each one goes by the class around it. */
    private static JavaClass namedClassOf(JavaClass javaClass) {
        return enclosing(javaClass, candidate -> !candidate.isAnonymousClass() && !candidate.isLocalClass())
                .orElse(javaClass);
    }

    private static String nameOf(JavaMethod method) {
        return nameOf(method.getOwner(), method);
    }

    private static String nameOf(JavaClass bean, JavaMethod method) {
        return bean.getName() + "." + method.getName();
    }

    /** The parameter types tell {@code deleteAll(entities)} from {@code deleteAll()}, which empties the table. */
    private static String withParameterTypes(String name, HasParameterTypes codeUnit) {
        return codeUnit
                .getRawParameterTypes()
                .stream()
                .map(JavaClass::getSimpleName)
                .collect(Collectors.joining(", ", name + "(", ")"));
    }

    private static String targetOf(JavaCodeUnitAccess<?> access) {
        return access.getTargetOwner().getSimpleName() + "." + access.getName();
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

    /** The class itself when it matches, or the nearest class around it that does. */
    private static Optional<JavaClass> enclosing(JavaClass javaClass, Predicate<JavaClass> wanted) {
        Optional<JavaClass> candidate = Optional.of(javaClass);
        while (candidate.isPresent() && !wanted.test(candidate.get())) {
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
