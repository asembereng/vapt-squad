// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
package example.grants;

import jakarta.persistence.EntityManager;
import java.util.List;
import org.springframework.stereotype.Service;

@Service
public class GrantService {
    private final EntityManager em;
    public GrantService(EntityManager em) { this.em = em; }

    @SuppressWarnings("unchecked")
    public List<Grant> byDonor(String donor) {
        return em.createNativeQuery("SELECT * FROM grants WHERE donor_code = '" + donor + "'", Grant.class).getResultList();
    }
}
