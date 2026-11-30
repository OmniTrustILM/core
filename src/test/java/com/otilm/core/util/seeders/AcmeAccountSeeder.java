package com.otilm.core.util.seeders;

import com.otilm.api.model.core.acme.AccountStatus;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.acme.AcmeAccount;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.repository.AcmeProfileRepository;
import com.otilm.core.dao.repository.acme.AcmeAccountRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

@Component
public class AcmeAccountSeeder {

    @Autowired
    private AcmeProfileRepository acmeProfileRepository;

    @Autowired
    private AcmeAccountRepository acmeAccountRepository;

    /** Seeds a valid, enabled ACME account on an ACME profile of its own, named after the account. */
    public AcmeAccount seedAcmeAccount(String accountId, RaProfile raProfile) {
        AcmeProfile acmeProfile = new AcmeProfile();
        acmeProfile.setName("acme-profile-" + accountId);
        acmeProfileRepository.save(acmeProfile);

        AcmeAccount acmeAccount = new AcmeAccount();
        acmeAccount.setAccountId(accountId);
        acmeAccount.setStatus(AccountStatus.VALID);
        acmeAccount.setEnabled(true);
        acmeAccount.setTermsOfServiceAgreed(true);
        acmeAccount.setAcmeProfile(acmeProfile);
        acmeAccount.setRaProfile(raProfile);
        return acmeAccountRepository.save(acmeAccount);
    }
}
