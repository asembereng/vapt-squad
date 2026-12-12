# Stack: Java / Kotlin server (Spring Boot, Spring Security, Jakarta EE, Hibernate, Quarkus, Micronaut)

Detected by `pom.xml` or `build.gradle(.kts)` that references Spring, Jakarta/Javax servlet, Quarkus or Micronaut.

## Tools
SpotBugs with FindSecBugs; Semgrep (`p/java`, `p/findsecbugs`); CodeQL `java-kotlin` (no build needed for Java; Kotlin needs a build); OWASP Dependency-Check or OSV-Scanner on `pom.xml`/Gradle lockfiles; `mvn dependency:tree` / `gradle dependencies` to find transitive versions; gitleaks; Burp/ZAP on a local instance.

## Mandatory coverage
- [ ] Spring Security filter chain: `SecurityFilterChain` rules ordered from specific to general; no `permitAll()` on broad patterns (`/api/**`); `anyRequest().authenticated()` at the end; actuator and error paths not accidentally open
- [ ] Method security: `@PreAuthorize`/`@Secured` enabled (`@EnableMethodSecurity`) and present on service methods that change critical data; object-level checks (ownership, tenant) not just roles
- [ ] Actuator: only `health`/`info` exposed publicly; `env`, `heapdump`, `threaddump`, `loggers`, `configprops`, `mappings`, `jolokia`, `gateway` not reachable (heapdump leaks secrets and sessions)
- [ ] Mass assignment: JPA entities bound directly from `@RequestBody`/`@ModelAttribute` (`role`, `enabled`, `owner`); use DTOs; `@InitBinder` allow-lists for form binding
- [ ] Injection: string-built JPQL/HQL/SQL (`createQuery("... " + x)`, `JdbcTemplate` with concatenation, `@Query(nativeQuery = true)` with SpEL concatenation); `Sort`/`ORDER BY` from user input
- [ ] Expression injection: SpEL (`SpelExpressionParser.parseExpression(user)`), OGNL, MVEL, EL in Thymeleaf fragments (`__${...}__` pre-processing), JEXL
- [ ] Template injection: Thymeleaf/Freemarker/Velocity templates or view names built from user input (`return "redirect:" + x` or `return "user/" + lang`)
- [ ] Deserialisation: `ObjectInputStream.readObject`, Jackson default typing (`activateDefaultTyping`, `@JsonTypeInfo(use = Id.CLASS)`), XStream, SnakeYAML `new Yaml()` (before 2.0) on untrusted input
- [ ] XML: XXE in `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory` without disabling DTDs/external entities
- [ ] SSRF: `RestTemplate`/`WebClient`/`URL.openConnection` with user URLs; Spring Cloud Gateway routes from config
- [ ] Logging: user input logged without encoding (log injection); old Log4j 2 versions (JNDI lookups, CVE-2021-44228 family); passwords and tokens logged
- [ ] CSRF: `csrf().disable()` justified only for stateless token APIs, never with cookie sessions
- [ ] CORS: `allowedOrigins("*")` with `allowCredentials(true)`; `@CrossOrigin` on sensitive controllers
- [ ] Sessions and JWT: session fixation protection on; JWT decoder pins the algorithm and validates issuer/audience; secrets not in `application.yml` committed to the repo
- [ ] File uploads and downloads: path traversal through `Paths.get(base, name)`; `MultipartFile.getOriginalFilename()` trusted; size limits (`spring.servlet.multipart.max-file-size`)
- [ ] Error handling: `server.error.include-stacktrace`/`include-message` not `always`; no stack traces in responses
- [ ] Transactions: check-then-act on balances or approvals without `@Transactional` + pessimistic/optimistic locking (`@Version`, `SELECT ... FOR UPDATE`)
- [ ] Build: dependency versions pinned; repositories limited to trusted ones; Gradle wrapper checksum verified (`distributionSha256Sum`); Maven plugins from trusted sources

## Common flaws and fixes
**Filter chain**
```java
@Bean
SecurityFilterChain api(HttpSecurity http) throws Exception {
    return http
        .authorizeHttpRequests(a -> a
            .requestMatchers("/actuator/health", "/actuator/info").permitAll()
            .requestMatchers("/actuator/**").hasRole("OPS")
            .requestMatchers("/api/admin/**").hasRole("ADMIN")
            .anyRequest().authenticated())
        .oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()))
        .build();
}
```
`management.endpoints.web.exposure.include=health,info` and put actuator on a separate internal port (`management.server.port`).

**Mass assignment**: accept a `record UpdateProfileRequest(String displayName, String phone)` and copy the allowed fields; never bind the entity.

**Ownership in the repository**: `findByIdAndOrganisationId(id, currentUser.orgId())` instead of `findById(id)`.

**Jackson**: never enable default typing for untrusted input; if polymorphism is needed, use `@JsonTypeInfo(use = Id.NAME)` with explicit `@JsonSubTypes`.

**XXE**: `dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); dbf.setXIncludeAware(false); dbf.setExpandEntityReferences(false);`

**Errors**: `server.error.include-stacktrace=never`, `server.error.include-message=never`, plus a `@ControllerAdvice` that logs details and returns a generic body with a correlation ID.
