package com.otilm.core.api;

import com.otilm.api.model.core.acme.Problem;
import com.otilm.api.model.core.acme.ProblemDocument;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.orm.ObjectOptimisticLockingFailureException;

import static org.assertj.core.api.Assertions.assertThat;

class AcmeExceptionHandlingAdviceTest {

    private final AcmeExceptionHandlingAdvice advice = new AcmeExceptionHandlingAdvice();

    @Test
    void answersConflictProblemWithoutInternalDetail_whenAConcurrentChangeWonTheRace() {
        // given
        var lostRace = new ObjectOptimisticLockingFailureException("com.otilm.core.dao.entity.acme.AcmeAccount", 42L);

        // when
        ResponseEntity<ProblemDocument> answer = advice.handleOptimisticLockingFailureException(lostRace);

        // then
        assertThat(answer.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        assertThat(answer.getBody()).isNotNull();
        assertThat(answer.getBody().getType()).isEqualTo(Problem.SERVER_INTERNAL.getType());
        assertThat(answer.getBody().getDetail()).doesNotContain("AcmeAccount");
    }
}
