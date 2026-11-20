package ee.ria.taraauthserver.authentication.eudi;

import ee.ria.taraauthserver.error.exceptions.BadRequestException;
import ee.ria.taraauthserver.session.TaraSession;
import ee.ria.taraauthserver.session.TaraAuthenticationState;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.servlet.view.RedirectView;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static ee.ria.taraauthserver.authentication.eudi.EudiControllerSupport.EUDI_VIEW;
import static ee.ria.taraauthserver.authentication.eudi.EudiControllerSupport.redirectToAuthInit;
import static ee.ria.taraauthserver.authentication.eudi.EudiControllerSupport.validateSession;
import static ee.ria.taraauthserver.error.ErrorCode.EUDI_CALLBACK_SESSION_NOT_FOUND;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.AUTHENTICATION_SUCCESS;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.CONSENT_NOT_REQUIRED;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.GET_LEGAL_PERSON_LIST;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.INIT_AUTH_PROCESS;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.INIT_CONSENT_PROCESS;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.LEGAL_PERSON_AUTHENTICATION_COMPLETED;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.LEGAL_PERSON_AUTHENTICATION_INIT;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.NATURAL_PERSON_AUTHENTICATION_COMPLETED;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.WAITING_EUDI_CALLBACK;

/**
 * Same-device flow: the wallet app runs on the device of the browser, opens the authorization request URI of the
 * verifier and, once the verifier has accepted its response, opens the callback with the response code in the browser.
 */
@Slf4j
@Controller
@ConditionalOnProperty(value = "tara.auth-methods.eudi-wallet.enabled")
@ConditionalOnProperty(value = "tara.auth-methods.eudi-wallet.web2app.enabled", matchIfMissing = true)
@RequiredArgsConstructor
public class EudiWeb2AppController {
    private static final String EUDI_CALLBACK_VIEW = "eudiCallback";
    /**
     * States of a login whose EUDI wallet authentication has been completed, possibly followed by later steps.
     */
    private static final Set<TaraAuthenticationState> COMPLETED_STATES = Set.of(
            NATURAL_PERSON_AUTHENTICATION_COMPLETED,
            LEGAL_PERSON_AUTHENTICATION_INIT,
            GET_LEGAL_PERSON_LIST,
            LEGAL_PERSON_AUTHENTICATION_COMPLETED,
            AUTHENTICATION_SUCCESS,
            INIT_CONSENT_PROCESS,
            CONSENT_NOT_REQUIRED);

    private final AuthEudiService authEudiService;

    @PostMapping(value = "/auth/eudi/web2app/init", produces = MediaType.TEXT_HTML_VALUE)
    public String initAuthentication(TaraSession taraSession, Model model) {
        log.info("Initiating EUDI wallet Web2App authentication session");
        validateSession(taraSession, Set.of(INIT_AUTH_PROCESS));

        String authorizationRequestUri = authEudiService.startWeb2AppAuthentication(taraSession);
        model.addAttribute("eudiAuthorizationRequestUri", authorizationRequestUri);
        model.addAttribute("eudiWeb2AppPollToken", taraSession.getEudiWeb2AppPollToken());
        return EUDI_VIEW;
    }

    @GetMapping(value = "/auth/eudi/web2app/callback", produces = MediaType.TEXT_HTML_VALUE)
    public String callback(Optional<TaraSession> optionalTaraSession,
                           @Pattern(regexp = "[A-Za-z0-9]{1,}", message = "only characters and numbers allowed")
                           @RequestParam @Size(max = 50) String responseCode,
                           HttpServletResponse response) {
        log.info("Handling EUDI wallet Web2App callback");
        // The URL carries the response code; keep it out of the Referer of anything this page leads to.
        response.setHeader("Referrer-Policy", "no-referrer");
        TaraSession taraSession = optionalTaraSession.orElseThrow(() ->
                new BadRequestException(EUDI_CALLBACK_SESSION_NOT_FOUND, "Session not found on EUDI wallet callback"));
        validateSession(taraSession, Set.of(WAITING_EUDI_CALLBACK));

        authEudiService.completeWeb2AppAuthentication(taraSession, responseCode);
        return EUDI_CALLBACK_VIEW;
    }

    /**
     * Polled by the page that opened the wallet, to show that the login has continued elsewhere or has failed.
     */
    @ResponseBody
    @GetMapping(value = "/auth/eudi/web2app/poll", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, String> pollAuthentication(Optional<TaraSession> optionalTaraSession,
                                                  @RequestParam(name = "pollToken", required = false) String pollToken) {
        log.info("Polling EUDI wallet Web2App authentication status");
        if (optionalTaraSession.isEmpty()) {
            // The session is gone: it expired, or a request from another tab of this browser ended it,
            // such as a callback that failed.
            return Map.of("status", "ENDED");
        }
        TaraSession taraSession = optionalTaraSession.get();
        if (!isCurrentPollToken(taraSession, pollToken)) {
            // The page that polls belongs to an earlier login of this browser. Its login has ended, but the session
            // is that of another login, in whatever state, and must be left as it is: no error, no invalidation.
            log.info("EUDI wallet Web2App poll does not belong to the login of the session");
            return Map.of("status", "ENDED");
        }
        if (taraSession.getState() != WAITING_EUDI_CALLBACK) {
            // The poll token is issued only to a login of this flow, so the flow needs no check of its own.
            validateSession(taraSession, COMPLETED_STATES);
            return Map.of("status", "COMPLETED");
        }
        validateSession(taraSession, Set.of(WAITING_EUDI_CALLBACK));
        authEudiService.pollWeb2AppAuthentication(taraSession);
        return Map.of("status", "PENDING");
    }

    private static boolean isCurrentPollToken(TaraSession taraSession, String pollToken) {
        String expectedPollToken = taraSession.getEudiWeb2AppPollToken();
        return pollToken != null && expectedPollToken != null && MessageDigest.isEqual(
                pollToken.getBytes(StandardCharsets.UTF_8), expectedPollToken.getBytes(StandardCharsets.UTF_8));
    }

    @PostMapping(value = "/auth/eudi/web2app/cancel", produces = MediaType.TEXT_HTML_VALUE)
    public RedirectView cancelAuthentication(TaraSession taraSession) {
        log.info("Canceling EUDI wallet Web2App authentication");
        validateSession(taraSession, Set.of(WAITING_EUDI_CALLBACK));

        authEudiService.cancelAuthentication(taraSession);
        return redirectToAuthInit(taraSession);
    }

}
