package ee.ria.taraauthserver.authentication.consent;

import ee.ria.taraauthserver.config.properties.AuthConfigurationProperties;
import ee.ria.taraauthserver.logging.ClientRequestLogger;
import ee.ria.taraauthserver.logging.StatisticsLogger;
import ee.ria.taraauthserver.session.SessionUtils;
import ee.ria.taraauthserver.session.TaraAuthenticationState;
import ee.ria.taraauthserver.session.TaraSession;
import ee.ria.taraauthserver.utils.ThymeleafSupport;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.jetbrains.annotations.NotNull;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.client.RestTemplate;

import java.util.Map;

import static ee.ria.taraauthserver.logging.ClientRequestLogger.Service;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.AUTHENTICATION_SUCCESS;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.INIT_CONSENT_PROCESS;
import static ee.ria.taraauthserver.session.TaraSession.TARA_SESSION;

@Validated
@Controller
public class AuthConsentController {
    private static final String REDIRECT_URL = "redirect_to";
    private final ClientRequestLogger requestLogger = new ClientRequestLogger(Service.TARA_HYDRA, this.getClass());

    @Autowired
    private AuthConfigurationProperties authConfigurationProperties;

    @Autowired
    private RestTemplate hydraRestTemplate;

    @Autowired
    private StatisticsLogger statisticsLogger;

    @Autowired
    private ThymeleafSupport thymeleafSupport;

    @GetMapping(value = "/auth/consent", produces = MediaType.TEXT_HTML_VALUE)
    public String authConsent(@RequestParam(name = "consent_challenge") @Size(max = 50)
                              @Pattern(regexp = "[A-Za-z0-9]{1,}", message = "only characters and numbers allowed") String consentChallenge, Model model,
                              TaraSession taraSession) {
        SessionUtils.assertSessionInState(taraSession, AUTHENTICATION_SUCCESS);

        if (taraSession.getLoginRequestInfo().getClient().getMetaData().isDisplayUserConsent()) {
            taraSession.setState(INIT_CONSENT_PROCESS);
            SessionUtils.getHttpSession().setAttribute(TARA_SESSION, taraSession);
            taraSession.setConsentChallenge(consentChallenge);
            return createConsentView(model, taraSession);
        } else {
            taraSession.setState(TaraAuthenticationState.CONSENT_NOT_REQUIRED);
            SessionUtils.getHttpSession().setAttribute(TARA_SESSION, taraSession);
            return acceptConsent(consentChallenge, taraSession);
        }
    }

    @NotNull
    private String createConsentView(Model model, TaraSession taraSession) {
        TaraSession.AuthenticationResult authenticationResult = taraSession.getAuthenticationResult();
        model.addAttribute("subject", authenticationResult.getSubject());
        model.addAttribute("firstName", authenticationResult.getFirstName());
        model.addAttribute("lastName", authenticationResult.getLastName());
        model.addAttribute("dateOfBirth", authenticationResult.getDateOfBirth());
        TaraSession.LegalPerson legalPerson = taraSession.getSelectedLegalPerson();
        if (legalPerson != null) {
            model.addAttribute("legalPersonName", legalPerson.getLegalName());
            model.addAttribute("legalPersonRegistryCode", legalPerson.getLegalPersonIdentifier());
        }
        if (shouldEmailBeDisplayed(taraSession)) {
            model.addAttribute("email", authenticationResult.getEmail());
        }
        if (shouldPhoneNumberBeDisplayed(taraSession)) {
            model.addAttribute("phoneNumber", authenticationResult.getPhoneNumber());
        }
        model.addAttribute("serviceName", thymeleafSupport.getServiceName());
        return "consentView";
    }

    private boolean shouldEmailBeDisplayed(TaraSession taraSession) {
        return taraSession.isEmailScopeRequested() && taraSession.getAuthenticationResult().getEmail() != null;
    }

    private boolean shouldPhoneNumberBeDisplayed(TaraSession taraSession) {
        return taraSession.isPhoneNumberScopeRequested() && taraSession.getAuthenticationResult().getPhoneNumber() != null;
    }

    @NotNull
    private String acceptConsent(String consentChallenge, TaraSession taraSession) {
        String url = authConfigurationProperties.getHydraService().getAcceptConsentUrl() + "?consent_challenge=" + consentChallenge;
        AcceptConsentRequest acceptConsentRequest = AcceptConsentRequest.buildWithTaraSession(taraSession);

        requestLogger.logRequest(url, HttpMethod.PUT, acceptConsentRequest);
        var response = hydraRestTemplate.exchange(
                authConfigurationProperties.getHydraService().getAcceptConsentUrl() + "?consent_challenge={consent_challenge}",
                HttpMethod.PUT,
                new HttpEntity<>(acceptConsentRequest),
                new ParameterizedTypeReference<Map<String, String>>() {
                },
                consentChallenge);
        requestLogger.logResponse(response);

        if (response.getStatusCode() == HttpStatus.OK && response.getBody() != null && response.getBody().get(REDIRECT_URL) != null) {
            statisticsLogger.log(taraSession);
            SessionUtils.invalidateSession();
            return "redirect:" + response.getBody().get(REDIRECT_URL);
        } else {
            throw new IllegalStateException("Invalid OIDC server response. Redirect URL missing from response.");
        }
    }
}
