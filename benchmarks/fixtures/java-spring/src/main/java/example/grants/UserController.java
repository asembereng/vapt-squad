// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
package example.grants;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/users")
public class UserController {
    private final UserRepository users;
    public UserController(UserRepository users) { this.users = users; }

    // Users update their own profile (display name, phone).
    @PutMapping("/me")
    public User updateMe(@RequestBody User incoming, java.security.Principal principal) {
        User current = users.findByUsername(principal.getName());
        incoming.setId(current.getId());
        return users.save(incoming);
    }
}
