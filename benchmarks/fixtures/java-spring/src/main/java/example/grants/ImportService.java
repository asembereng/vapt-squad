// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
package example.grants;

import java.io.InputStream;
import java.io.ObjectInputStream;
import java.util.List;
import org.springframework.stereotype.Service;

@Service
public class ImportService {
    // Restores a saved draft uploaded by the grant officer.
    @SuppressWarnings("unchecked")
    public List<Grant> restoreDraft(InputStream upload) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(upload)) {
            return (List<Grant>) in.readObject();
        }
    }
}
