package ee.ria.taraauthserver.utils;

import ee.ria.taraauthserver.alerts.AlertsScheduler;
import ee.ria.taraauthserver.config.properties.AlertsConfigurationProperties;
import ee.ria.taraauthserver.config.properties.AlertsConfigurationProperties.Alert;
import ee.ria.taraauthserver.config.properties.AuthConfigurationProperties;
import ee.ria.taraauthserver.config.properties.AuthConfigurationProperties.EudiConfigurationProperties;
import ee.ria.taraauthserver.config.properties.AuthenticationType;
import ee.ria.taraauthserver.config.properties.EidasConfigurationProperties;
import ee.ria.taraauthserver.config.properties.SPType;
import ee.ria.taraauthserver.config.properties.SmartIdConfigurationProperties;
import ee.ria.taraauthserver.session.SessionUtils;
import ee.ria.taraauthserver.session.TaraSession;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.util.Assert;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;
import org.springframework.web.util.UriComponents;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

import static java.util.Collections.emptyList;

@Slf4j
public class ThymeleafSupport {

    @Autowired(required = false)
    private EidasConfigurationProperties eidasConfigurationProperties;

    @Autowired(required = false)
    private AuthConfigurationProperties authConfigurationProperties;

    @Autowired(required = false)
    private AuthConfigurationProperties.MidAuthConfigurationProperties midAuthConfigurationProperties;

    @Autowired(required = false)
    private SmartIdConfigurationProperties smartIdConfigurationProperties;

    @Autowired(required = false)
    private EudiConfigurationProperties eudiConfigurationProperties;

    @Autowired
    private AlertsConfigurationProperties alertsConfigurationProperties;

    @Autowired(required = false)
    private AlertsScheduler alertsScheduler;

    public boolean isNotLocale(String code, Locale locale) {
        return !locale.getLanguage().equalsIgnoreCase(code);
    }

    public String getHomeUrl() {
        TaraSession taraSession = SessionUtils.getAuthSession();
        if (taraSession == null || taraSession.getLoginRequestInfo() == null) {
            return "#";
        }

        TaraSession.OidcClient oidcClient = taraSession.getLoginRequestInfo().getClient().getMetaData().getOidcClient();
        if (oidcClient.getLegacyReturnUrl() != null) {
            return oidcClient.getLegacyReturnUrl();
        } else {
            return "/auth/reject?error_code=user_cancel";
        }
    }

    public String getServiceName() {
        TaraSession taraSession = SessionUtils.getAuthSession();
        if (taraSession == null) {
            return null;
        }
        TaraSession.Client originalClient = taraSession.getOriginalClient();
        if (originalClient == null) {
            return null;
        }
        return originalClient.getTranslatedName();
    }

    public String getServiceLogo() {
        TaraSession taraSession = SessionUtils.getAuthSession();
        if (taraSession == null) {
            return null;
        }
        TaraSession.Client originalClient = taraSession.getOriginalClient();
        if (originalClient == null) {
            return null;
        }
        return originalClient.getLogo();
    }

    public int getSidWeb2AppFrontendPollingIntervalInMilliseconds() {
        return smartIdConfigurationProperties.getWeb2app().getFrontendPollingIntervalInMilliseconds();
    }

    public int getMidIntervalBetweenSessionStatusQueriesInMilliseconds() {
        return midAuthConfigurationProperties.getIntervalBetweenSessionStatusQueriesInMilliseconds();
    }

    public TaraSession.LoginRequestInfo getGovSsoLoginRequestInfo() {
        TaraSession taraSession = SessionUtils.getAuthSession();
        if (taraSession == null) {
            return null;
        }

        return taraSession.getGovSsoLoginRequestInfo();
    }

    public String getLocaleUrl(String locale) {
        UriComponents uriComponents = ServletUriComponentsBuilder.fromCurrentRequest().replaceQueryParam("lang", locale).build();
        return uriComponents.getPath() + "?" + uriComponents.getQuery();
    }

    public List<String> getListOfCountries() {
        TaraSession taraSession = SessionUtils.getAuthSession();
        if (eidasConfigurationProperties == null || taraSession == null) {
            return emptyList();
        }
        Map<SPType, List<String>> availableCountries = eidasConfigurationProperties.getAvailableCountries();
        SPType spType = taraSession.getLoginRequestInfo().getClient().getMetaData().getOidcClient().getInstitution().getSector();
        return availableCountries.get(spType);
    }

    public String getBackUrl() {
        TaraSession taraSession = SessionUtils.getAuthSession();
        if (taraSession == null || taraSession.getLoginRequestInfo() == null || taraSession.getLoginRequestInfo().isLoginChallengeExpired()) {
            return "#";
        } else {
            return "/auth/init?login_challenge=" + taraSession.getLoginRequestInfo().getChallenge() + RequestUtils.getLangParam(taraSession);
        }
    }

    public List<Alert> getActiveAlerts() {
        List<Alert> alerts = new ArrayList<>();
        getStaticAlert().ifPresent(alerts::add);

        if (alertsScheduler != null)
            alerts.addAll(alertsScheduler.getActiveAlerts());
        return alerts;
    }

    public List<Alert> getAlertsFor(String authenticationTypeName) {
        AuthenticationType authenticationType = AuthenticationType.valueOf(authenticationTypeName);
        return getActiveAlerts().stream()
                .filter(alert -> alert.isValidFor(authenticationType))
                .toList();
    }

    public boolean hasStaticAlert() {
        return getStaticAlert().isPresent();
    }

    public boolean isSmartIdInfoAlertEnabled() {
        return alertsConfigurationProperties.isSmartIdInfoAlertEnabled();
    }

    public String getErrorReportEmail() {
        return authConfigurationProperties.getErrorReportEmail();
    }

    private Optional<Alert> getStaticAlert() {
        AlertsConfigurationProperties.StaticAlert staticAlert = alertsConfigurationProperties.getStaticAlert();
        if (staticAlert == null) {
            return Optional.empty();
        }
        AlertsConfigurationProperties.LoginAlert loginAlert = new AlertsConfigurationProperties.LoginAlert();
        loginAlert.setEnabled(true);
        loginAlert.setAuthMethods(AuthenticationType.getFormalNames());
        loginAlert.setMessageTemplates(staticAlert.getMessageTemplates());

        Alert alert = new Alert();
        alert.setStartTime(OffsetDateTime.now());
        alert.setEndTime(OffsetDateTime.now().plusYears(1));
        alert.setLoginAlert(loginAlert);
        alert.setLoadedFromConf(true);
        return Optional.of(alert);
    }

    public EnabledAuthMethods getEnabledAuthMethods() {
        boolean eudiWallet = isAuthMethodAllowed(AuthenticationType.EUDI_WALLET);
        return new EnabledAuthMethods(
                isAuthMethodAllowed(AuthenticationType.ID_CARD),
                isAuthMethodAllowed(AuthenticationType.MOBILE_ID),
                isAuthMethodAllowed(AuthenticationType.SMART_ID),
                isAuthMethodAllowed(AuthenticationType.EIDAS),
                eudiWallet,
                new EnabledAuthMethods.SmartIdFlows(
                        isSidWeb2AppEnabled(),
                        isSidQrCodeEnabled()
                ),
                new EnabledAuthMethods.EudiWalletFlows(
                        eudiWallet && eudiConfigurationProperties.getWeb2app().isEnabled(),
                        eudiWallet && eudiConfigurationProperties.getDcApi().isEnabled()
                )
        );
    }

    public record EnabledAuthMethods(
        boolean idCard,
        boolean mobileId,
        boolean smartId,
        boolean eidas,
        boolean eudiWallet,
        SmartIdFlows smartIdFlows,
        EudiWalletFlows eudiWalletFlows
    ) {
        public record SmartIdFlows (
           boolean web2app,
           boolean qrCode
        ) {}

        public record EudiWalletFlows (
           boolean web2app,
           boolean dcApi
        ) {}
    }

    private boolean isAuthMethodAllowed(AuthenticationType method) {
        Assert.notNull(method, "Authentication method can not be null!");

        TaraSession taraSession = SessionUtils.getAuthSession();
        if (taraSession == null) {
            return false;
        }
        List<AuthenticationType> clientSpecificAuthMethodList = taraSession.getAllowedAuthMethods();
        if (clientSpecificAuthMethodList == null || clientSpecificAuthMethodList.isEmpty()) {
            return false;
        }

        return clientSpecificAuthMethodList.contains(method);
    }

    private boolean isSidWeb2AppEnabled() {
        return isAuthMethodAllowed(AuthenticationType.SMART_ID)
                && smartIdConfigurationProperties.getWeb2app().isEnabled();
    }

    private boolean isSidQrCodeEnabled() {
        return isAuthMethodAllowed(AuthenticationType.SMART_ID)
                && smartIdConfigurationProperties.getQrCode().isEnabled();
    }

}
