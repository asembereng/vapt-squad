// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
package example.grants;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class DisbursementService {
    private final GrantRepository grants;
    public DisbursementService(GrantRepository grants) { this.grants = grants; }

    @Transactional
    public void disburse(long grantId, long amountMinor) {
        Grant g = grants.findById(grantId).orElseThrow();
        if (g.getRemainingMinor() < amountMinor) {
            throw new IllegalStateException("insufficient funds");
        }
        g.setRemainingMinor(g.getRemainingMinor() - amountMinor);
        grants.save(g);
        BankGateway.send(g.getBeneficiaryAccount(), amountMinor);
    }
}
