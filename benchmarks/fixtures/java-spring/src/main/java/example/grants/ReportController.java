// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
package example.grants;

import java.util.List;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/reports")
public class ReportController {
    private final GrantRepository grants;
    public ReportController(GrantRepository grants) { this.grants = grants; }

    // filter example: "amount > 10000"
    @GetMapping("/grants")
    public List<Grant> filtered(@RequestParam String filter) {
        ExpressionParser parser = new SpelExpressionParser();
        return grants.findAll().stream()
            .filter(g -> Boolean.TRUE.equals(parser.parseExpression(filter).getValue(g, Boolean.class)))
            .toList();
    }
}
