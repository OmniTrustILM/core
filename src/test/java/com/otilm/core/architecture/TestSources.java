package com.otilm.core.architecture;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.BodyDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.TypeDeclaration;
import com.github.javaparser.ast.comments.LineComment;
import com.github.javaparser.ast.expr.AnnotationExpr;
import com.github.javaparser.ast.expr.LambdaExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.MethodReferenceExpr;
import com.github.javaparser.ast.expr.Name;
import com.github.javaparser.ast.nodeTypes.NodeWithAnnotations;
import com.github.javaparser.ast.stmt.BlockStmt;
import com.github.javaparser.ast.type.ArrayType;
import com.github.javaparser.ast.type.ClassOrInterfaceType;
import com.github.javaparser.ast.type.Type;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaMethod;
import com.tngtech.archunit.core.domain.Source;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Reads the members of a test class from its source file, which keeps the comments and member order that bytecode
 * drops. Each file is parsed once, and only the facts the rules read are kept.
 */
final class TestSources {

    private static final Set<String> TEST_ANNOTATIONS = Set
            .of("Test", "ParameterizedTest", "RepeatedTest", "TestFactory", "TestTemplate");
    private static final Set<String> LIFECYCLE_ANNOTATIONS = Set.of("BeforeEach", "AfterEach", "BeforeAll", "AfterAll");
    private static final Set<String> EXCEPTION_ASSERTIONS = Set.of("assertThatThrownBy", "isThrownBy");
    private static final List<String> BLOCK_ORDER = List.of("given", "when", "then");
    private static final Pattern BLOCK_LABEL = Pattern.compile("(given|when|then)(\\s*:.*|\\s+[—–-]\\s.*)?");
    private static final Pattern SEPARATOR = Pattern.compile("── (.+?) ─+");

    private static final JavaParser PARSER = new JavaParser(
            new ParserConfiguration().setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_21));
    private static final Map<Path, Map<String, List<Member>>> MEMBERS_BY_CLASS_BY_FILE = new ConcurrentHashMap<>();

    private TestSources() {
    }

    enum Kind {
        TEST,
        LIFECYCLE,
        HELPER,
        GROUP,
        OTHER
    }

    /**
     * A member of a test class in declaration order. {@code separatorAbove} is the label of the separator line between
     * the previous member and this one, or empty.
     */
    record Member(Kind kind, String name, List<String> parameterTypes, boolean labelsItsBlocks,
            boolean assertsOnAnInlineCall, String separatorAbove, int beginLine, int endLine) {

        boolean spans(int line) {
            return beginLine <= line && line <= endLine;
        }

        boolean isMethod() {
            return kind == Kind.TEST || kind == Kind.LIFECYCLE || kind == Kind.HELPER;
        }
    }

    static Optional<List<Member>> membersOf(JavaClass javaClass) {
        return sourceFileOf(javaClass)
                .map(file -> MEMBERS_BY_CLASS_BY_FILE.computeIfAbsent(file, TestSources::readMembers))
                .map(membersByClass -> membersByClass.get(javaClass.getName()));
    }

    /**
     * Finds the declaration of {@code method}: the one of its name whose lines hold its first line of code, which tells
     * overloads apart. A method without code is matched by its parameter types' simple names, then by their count.
     */
    static Optional<Member> memberOf(JavaMethod method) {
        int firstCodeLine = method.getSourceCodeLocation().getLineNumber();
        return membersOf(method.getOwner()).flatMap(members -> {
            List<Member> sameName = members
                    .stream()
                    .filter(member -> member.isMethod() && member.name().equals(method.getName()))
                    .toList();
            return sameName
                    .stream()
                    .filter(member -> member.spans(firstCodeLine))
                    .findFirst()
                    .or(() -> memberWithParametersOf(method, sameName));
        });
    }

    private static Optional<Member> memberWithParametersOf(JavaMethod method, List<Member> sameName) {
        List<String> parameterTypes = method.getRawParameterTypes().stream().map(JavaClass::getSimpleName).toList();
        return sameName
                .stream()
                .filter(member -> member.parameterTypes().equals(parameterTypes))
                .findFirst()
                .or(() -> sameName
                        .stream()
                        .filter(member -> member.parameterTypes().size() == parameterTypes.size())
                        .findFirst());
    }

    private static Optional<Path> sourceFileOf(JavaClass javaClass) {
        JavaClass outermost = javaClass;
        while (outermost.getEnclosingClass().isPresent()) {
            outermost = outermost.getEnclosingClass().get();
        }
        Optional<Source> source = outermost.getSource();
        Optional<String> fileName = source.flatMap(Source::getFileName);
        if (source.isEmpty() || fileName.isEmpty()) {
            return Optional.empty();
        }
        Path packageDirectory = Path.of("", outermost.getPackageName().split("\\."));
        Path file = testSourceRootOf(source.get().getUri(), packageDirectory)
                .resolve(packageDirectory)
                .resolve(fileName.get());
        return Files.isRegularFile(file) ? Optional.of(file) : Optional.empty();
    }

    /** Finds {@code src/test/java} from a compiled class under {@code target/test-classes}. */
    private static Path testSourceRootOf(URI classFile, Path packageDirectory) {
        Path classesRoot = Path.of(classFile).getParent();
        for (int level = 0; level < packageDirectory.getNameCount(); level++) {
            classesRoot = classesRoot.getParent();
        }
        Path sourceRoot = classesRoot.getParent().getParent().resolve(Path.of("src", "test", "java"));
        if (!Files.isDirectory(sourceRoot)) {
            throw new IllegalStateException("Test sources for " + classFile + " are expected at " + sourceRoot);
        }
        return sourceRoot;
    }

    private static Map<String, List<Member>> readMembers(Path file) {
        CompilationUnit unit = parse(file);
        List<LineComment> lineComments = unit
                .getAllComments()
                .stream()
                .filter(LineComment.class::isInstance)
                .map(LineComment.class::cast)
                .toList();
        String prefix = unit.getPackageDeclaration().map(declaration -> declaration.getNameAsString() + ".").orElse("");
        Map<String, List<Member>> membersByClass = new HashMap<>();
        unit.getTypes().forEach(type -> collect(type, prefix + type.getNameAsString(), lineComments, membersByClass));
        return membersByClass;
    }

    private static CompilationUnit parse(Path file) {
        try {
            ParseResult<CompilationUnit> result = PARSER.parse(file);
            return result
                    .getResult()
                    .filter(unit -> result.isSuccessful())
                    .orElseThrow(() -> new IllegalStateException("Cannot parse " + file + ": " + result.getProblems()));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static void collect(TypeDeclaration<?> type, String binaryName, List<LineComment> lineComments,
            Map<String, List<Member>> membersByClass) {
        List<Member> members = new ArrayList<>();
        int previousEnd = lineOf(type.getName(), true);
        for (BodyDeclaration<?> declaration : type.getMembers()) {
            int begin = lineOf(declaration, false);
            String separator = separatorBetween(lineComments, previousEnd, begin);
            members.add(memberOf(declaration, separator));
            previousEnd = lineOf(declaration, true);
            if (declaration instanceof TypeDeclaration<?> memberType) {
                collect(memberType, binaryName + "$" + memberType.getNameAsString(), lineComments, membersByClass);
            }
        }
        membersByClass.put(binaryName, List.copyOf(members));
    }

    private static Member memberOf(BodyDeclaration<?> declaration, String separatorAbove) {
        int beginLine = lineOf(declaration, false);
        int endLine = lineOf(declaration, true);
        if (declaration instanceof MethodDeclaration method) {
            Set<String> annotations = annotationNamesOf(method);
            Kind kind = annotations.stream().anyMatch(TEST_ANNOTATIONS::contains)
                    ? Kind.TEST
                    : annotations.stream().anyMatch(LIFECYCLE_ANNOTATIONS::contains) ? Kind.LIFECYCLE : Kind.HELPER;
            List<String> parameterTypes = method.getParameters().stream().map(TestSources::simpleTypeName).toList();
            Optional<BlockStmt> body = method.getBody();
            return new Member(kind, method.getNameAsString(), parameterTypes,
                    body.map(TestSources::labelsItsBlocks).orElse(true),
                    body.map(TestSources::assertsOnAnInlineCall).orElse(false), separatorAbove, beginLine, endLine);
        }
        if (declaration instanceof TypeDeclaration<?> type && annotationNamesOf(type).contains("Nested")) {
            return new Member(Kind.GROUP, type.getNameAsString(), List.of(), true, false, separatorAbove, beginLine,
                    endLine);
        }
        return new Member(Kind.OTHER, "", List.of(), true, false, separatorAbove, beginLine, endLine);
    }

    private static boolean labelsItsBlocks(BlockStmt body) {
        List<String> labels = body
                .getAllContainedComments()
                .stream()
                .filter(LineComment.class::isInstance)
                .sorted((left, right) -> Integer.compare(lineOf(left, false), lineOf(right, false)))
                .map(comment -> BLOCK_LABEL.matcher(comment.getContent().strip()))
                .filter(Matcher::matches)
                .map(matcher -> matcher.group(1))
                .distinct()
                .toList();
        return labels.equals(BLOCK_ORDER);
    }

    private static boolean assertsOnAnInlineCall(BlockStmt body) {
        return !body
                .findAll(MethodCallExpr.class,
                        call -> EXCEPTION_ASSERTIONS.contains(call.getNameAsString())
                                && call.getArguments().isNonEmpty()
                                && (call.getArgument(0) instanceof LambdaExpr
                                        || call.getArgument(0) instanceof MethodReferenceExpr))
                .isEmpty();
    }

    private static String separatorBetween(List<LineComment> lineComments, int afterLine, int beforeLine) {
        return lineComments
                .stream()
                .filter(comment -> lineOf(comment, false) > afterLine && lineOf(comment, false) < beforeLine)
                .map(comment -> SEPARATOR.matcher(comment.getContent().strip()))
                .filter(Matcher::matches)
                .map(matcher -> matcher.group(1))
                .reduce((earlier, later) -> later)
                .orElse("");
    }

    private static Set<String> annotationNamesOf(NodeWithAnnotations<?> annotated) {
        return annotated
                .getAnnotations()
                .stream()
                .map(AnnotationExpr::getName)
                .map(Name::getIdentifier)
                .collect(Collectors.toSet());
    }

    private static String simpleTypeName(Parameter parameter) {
        String name = simpleTypeName(parameter.getType());
        return parameter.isVarArgs() ? name + "[]" : name;
    }

    private static String simpleTypeName(Type type) {
        if (type instanceof ArrayType array) {
            return simpleTypeName(array.getComponentType()) + "[]";
        }
        if (type instanceof ClassOrInterfaceType classType) {
            return classType.getNameAsString();
        }
        return type.asString();
    }

    private static int lineOf(Node node, boolean end) {
        return node
                .getRange()
                .map(range -> end ? range.end.line : range.begin.line)
                .orElseThrow(() -> new IllegalStateException("Parsed node without a position: " + node));
    }
}
