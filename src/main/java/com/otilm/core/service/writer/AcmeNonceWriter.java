package com.otilm.core.service.writer;

import com.otilm.core.dao.entity.acme.AcmeNonce;
import com.otilm.core.dao.repository.acme.AcmeNonceRepository;
import com.otilm.core.service.acme.AcmeConstants;
import com.otilm.core.util.AcmeCommonHelper;
import com.otilm.core.util.AcmeRandomGeneratorAndValidator;
import java.util.Date;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writer bean for ACME replay nonces (RFC 8555, section 6.5).
 */
@Service
public class AcmeNonceWriter {

    private final AcmeNonceRepository acmeNonceRepository;

    public AcmeNonceWriter(AcmeNonceRepository acmeNonceRepository) {
        this.acmeNonceRepository = acmeNonceRepository;
    }

    /**
     * Uses up the nonce. The delete takes the row lock, so of two requests carrying the same nonce only one deletes it.
     *
     * @return whether the nonce was issued, not used before and not expired
     */
    @Transactional
    public boolean consume(String nonce) {
        return acmeNonceRepository.deleteUnexpired(nonce, new Date()) == 1;
    }

    /**
     * Deletes the nonces that expired before the given time.
     *
     * @return the number of nonces deleted
     */
    @Transactional
    public long deleteExpired(Date now) {
        return acmeNonceRepository.deleteByExpiresBefore(now);
    }

    /**
     * Issues a nonce, valid for {@link AcmeConstants#NONCE_VALIDITY} seconds.
     */
    @Transactional
    public String issue() {
        Date created = new Date();
        AcmeNonce acmeNonce = new AcmeNonce();
        acmeNonce.setNonce(AcmeRandomGeneratorAndValidator.generateNonce());
        acmeNonce.setCreated(created);
        acmeNonce.setExpires(AcmeCommonHelper.addSeconds(created, AcmeConstants.NONCE_VALIDITY));
        acmeNonceRepository.save(acmeNonce);
        return acmeNonce.getNonce();
    }

}
