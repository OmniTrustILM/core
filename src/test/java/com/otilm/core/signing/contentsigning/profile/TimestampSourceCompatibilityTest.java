package com.otilm.core.signing.contentsigning.profile;

import com.otilm.api.model.common.enums.cryptography.DigestAlgorithm;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFamilyDeclarationDto;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import static com.otilm.core.util.builders.SignatureFamilyDeclarationDtoBuilder.aFamilyDeclaration;
import static org.assertj.core.api.Assertions.assertThat;

class TimestampSourceCompatibilityTest {

    private static final Set<SignatureAlgorithm> CLASSICAL_TOKEN_ALGORITHMS = EnumSet
            .of(SignatureAlgorithm.SHA256_WITH_RSA, SignatureAlgorithm.SHA256_WITH_ECDSA);
    private static final List<DigestAlgorithm> EVERY_DIGEST = List.of();

    @Test
    void acceptsAnySource_whenTheFamilyDeclaresNeitherSet() {
        // given
        SignatureFamilyDeclarationDto silentFamily = aFamilyDeclaration()
                .withHighestLevel(SignatureLevel.TIMESTAMPED)
                .build();

        // when
        Optional<String> violation = TimestampSourceCompatibility
                .violation(silentFamily, resolveSourceTo(SignatureAlgorithm.ML_DSA_87),
                        List.of(DigestAlgorithm.SHA_256));

        // then
        assertThat(violation).isEmpty();
    }

    @Test
    void acceptsAnySource_whenTheFamilyStopsAtSigned() {
        // given
        SignatureFamilyDeclarationDto signedOnly = aFamilyDeclaration()
                .withHighestLevel(SignatureLevel.SIGNED)
                .withTimestampSignatureAlgorithms(CLASSICAL_TOKEN_ALGORITHMS)
                .withTimestampImprintDigestAlgorithms(Set.of(DigestAlgorithm.SHA_512))
                .build();

        // when
        Optional<String> violation = TimestampSourceCompatibility
                .violation(signedOnly, resolveSourceTo(SignatureAlgorithm.ML_DSA_87), List.of(DigestAlgorithm.SHA_256));

        // then
        assertThat(violation).isEmpty();
    }

    // ── TokenSignatureAlgorithm ───────────────────────────────────────────────

    @Nested
    class TokenSignatureAlgorithm {

        @Test
        void namesTheAlgorithmAndTheFamily_whenTheSourceSignsOutsideTheFamilysAlgorithms() {
            // given
            var unembeddable = SignatureAlgorithm.ML_DSA_87;

            // when
            Optional<String> violation = TimestampSourceCompatibility
                    .violation(createClassicalPades(), resolveSourceTo(unembeddable), EVERY_DIGEST);

            // then
            assertThat(violation)
                    .hasValueSatisfying(reason -> assertThat(reason)
                            .contains(unembeddable.getCode())
                            .contains("PAdES")
                            .contains(SignatureAlgorithm.SHA256_WITH_RSA.getCode()));
        }

        @Test
        void acceptsTheSource_whenItSignsWithADeclaredAlgorithm() {
            // given
            var embeddable = SignatureAlgorithm.SHA256_WITH_ECDSA;

            // when
            Optional<String> violation = TimestampSourceCompatibility
                    .violation(createClassicalPades(), resolveSourceTo(embeddable), EVERY_DIGEST);

            // then
            assertThat(violation).isEmpty();
        }

        @Test
        void refusesTheSource_whenItsAlgorithmCannotBeResolved() {
            // given
            Supplier<Optional<SignatureAlgorithm>> unresolvable = Optional::empty;

            // when
            Optional<String> violation = TimestampSourceCompatibility
                    .violation(createClassicalPades(), unresolvable, EVERY_DIGEST);

            // then
            assertThat(violation).hasValueSatisfying(reason -> assertThat(reason).contains("cannot be resolved"));
        }

        @Test
        void leavesTheAlgorithmUnresolved_whenTheFamilyDoesNotRestrictIt() {
            // given
            SignatureFamilyDeclarationDto unrestricted = aFamilyDeclaration()
                    .withHighestLevel(SignatureLevel.TIMESTAMPED)
                    .withTimestampImprintDigestAlgorithms(Set.of(DigestAlgorithm.SHA_512))
                    .build();
            Supplier<Optional<SignatureAlgorithm>> mustNotResolve = () -> {
                throw new AssertionError("the algorithm was resolved for a family that does not restrict it");
            };

            // when
            Optional<String> violation = TimestampSourceCompatibility
                    .violation(unrestricted, mustNotResolve, EVERY_DIGEST);

            // then
            assertThat(violation).isEmpty();
        }
    }

    // ── ImprintDigestAlgorithms ───────────────────────────────────────────────

    @Nested
    class ImprintDigestAlgorithms {

        @Test
        void namesTheMissingDigestAndTheFamily_whenTheSourceDoesNotAcceptEveryDeclaredDigest() {
            // given
            List<DigestAlgorithm> sha256Only = List.of(DigestAlgorithm.SHA_256);

            // when
            Optional<String> violation = TimestampSourceCompatibility
                    .violation(createPadesAskingFor(DigestAlgorithm.SHA_256, DigestAlgorithm.SHA_512),
                            resolveSourceTo(SignatureAlgorithm.SHA256_WITH_RSA), sha256Only);

            // then
            assertThat(violation)
                    .hasValueSatisfying(reason -> assertThat(reason)
                            .contains(DigestAlgorithm.SHA_512.getCode())
                            .doesNotContain(DigestAlgorithm.SHA_256.getCode())
                            .contains("PAdES"));
        }

        @Test
        void acceptsTheSource_whenItAcceptsEveryDigest() {
            // given — a source with no allowed digests accepts every one

            // when
            Optional<String> violation = TimestampSourceCompatibility
                    .violation(createPadesAskingFor(DigestAlgorithm.SHA_512),
                            resolveSourceTo(SignatureAlgorithm.SHA256_WITH_RSA), EVERY_DIGEST);

            // then
            assertThat(violation).isEmpty();
        }

        @Test
        void acceptsTheSource_whenItAcceptsEveryDeclaredDigestAmongOthers() {
            // given
            List<DigestAlgorithm> sha256AndSha512 = List.of(DigestAlgorithm.SHA_256, DigestAlgorithm.SHA_512);

            // when
            Optional<String> violation = TimestampSourceCompatibility
                    .violation(createPadesAskingFor(DigestAlgorithm.SHA_512),
                            resolveSourceTo(SignatureAlgorithm.SHA256_WITH_RSA), sha256AndSha512);

            // then
            assertThat(violation).isEmpty();
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static SignatureFamilyDeclarationDto createClassicalPades() {
        return aFamilyDeclaration()
                .withHighestLevel(SignatureLevel.TIMESTAMPED)
                .withTimestampSignatureAlgorithms(CLASSICAL_TOKEN_ALGORITHMS)
                .build();
    }

    private static SignatureFamilyDeclarationDto createPadesAskingFor(DigestAlgorithm... imprintDigests) {
        return aFamilyDeclaration()
                .withHighestLevel(SignatureLevel.TIMESTAMPED)
                .withTimestampImprintDigestAlgorithms(Set.of(imprintDigests))
                .build();
    }

    private static Supplier<Optional<SignatureAlgorithm>> resolveSourceTo(SignatureAlgorithm algorithm) {
        return () -> Optional.of(algorithm);
    }
}
