// vapt-squad lab smoke-test app (deliberate flaw: notes have no owner check). Never deploy.
package lab;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@SpringBootApplication
@RestController
public class App {
    record Creds(String username, String password) {}
    record Note(Long id, Long owner_id, String title) {}
    record User(Long id, String username, String password) {}

    private final Map<String, User> users = new ConcurrentHashMap<>();
    private final Map<String, Long> tokens = new ConcurrentHashMap<>();
    private final Map<Long, Note> notes = new ConcurrentHashMap<>();
    private final AtomicLong ids = new AtomicLong();

    public static void main(String[] args) { SpringApplication.run(App.class, args); }

    static String hash(String p) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(p.getBytes()));
    }

    Long user(String auth) {
        Long id = tokens.get(auth == null ? "" : auth.replace("Bearer ", ""));
        if (id == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "login required");
        return id;
    }

    @GetMapping("/") String root() { return "ok"; }

    @PostMapping("/api/register") @ResponseStatus(HttpStatus.CREATED)
    Map<String, Long> register(@RequestBody Creds c) throws Exception {
        User u = new User(ids.incrementAndGet(), c.username(), hash(c.password()));
        users.put(c.username(), u);
        return Map.of("id", u.id());
    }

    @PostMapping("/api/login")
    Map<String, String> login(@RequestBody Creds c) throws Exception {
        User u = users.get(c.username());
        if (u == null || !u.password().equals(hash(c.password())))
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "bad credentials");
        byte[] b = new byte[24];
        new SecureRandom().nextBytes(b);
        String token = HexFormat.of().formatHex(b);
        tokens.put(token, u.id());
        return Map.of("token", token);
    }

    @PostMapping("/api/notes") @ResponseStatus(HttpStatus.CREATED)
    Map<String, Long> create(@RequestBody Map<String, String> body, @RequestHeader(value = "Authorization", required = false) String auth) {
        Note n = new Note(ids.incrementAndGet(), user(auth), body.get("title"));
        notes.put(n.id(), n);
        return Map.of("id", n.id());
    }

    @GetMapping("/api/notes/{id}") // flaw: no owner check
    Note read(@PathVariable Long id, @RequestHeader(value = "Authorization", required = false) String auth) {
        user(auth);
        Note n = notes.get(id);
        if (n == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "not found");
        return n;
    }
}
