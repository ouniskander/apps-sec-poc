package local.bank.web;

import local.bank.service.AccountSearchService;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/accounts/search")
public class AccountSearchController {

    private final AccountSearchService searchService;

    public AccountSearchController(AccountSearchService searchService) {
        this.searchService = searchService;
    }

    @GetMapping
    public List<Map<String, Object>> search(@RequestParam("iban") String iban,
                                            @AuthenticationPrincipal Jwt jwt) {
        String username = jwt.getClaimAsString("preferred_username");
        return searchService.search(username, iban);
    }
}
