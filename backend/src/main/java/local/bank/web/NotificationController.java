package local.bank.web;

import jakarta.validation.Valid;
import local.bank.web.dto.TemplatePreviewRequest;
import local.bank.web.dto.TemplatePreviewResponse;
import org.apache.commons.text.StringSubstitutor;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * TOPIC 07 (A06): renders a user-supplied notification template with Apache
 * Commons Text's interpolating substitutor. At commons-text 1.9 the default
 * lookups include dns/url/script (CVE-2022-42889), so a crafted ${...} placeholder
 * is a server-side injection primitive. Fixed by upgrading to 1.10.0.
 */
@RestController
@RequestMapping("/api/notifications")
public class NotificationController {

    @PostMapping("/preview")
    public TemplatePreviewResponse preview(@Valid @RequestBody TemplatePreviewRequest request,
                                           @AuthenticationPrincipal Jwt jwt) {
        String rendered = StringSubstitutor.createInterpolator().replace(request.template());
        return new TemplatePreviewResponse(rendered);
    }
}
