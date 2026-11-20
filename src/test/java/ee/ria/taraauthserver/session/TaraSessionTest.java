package ee.ria.taraauthserver.session;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import ee.ria.taraauthserver.config.properties.AuthConfigurationProperties;
import ee.ria.taraauthserver.config.properties.AuthConfigurationProperties.AuthMethodProperties;
import ee.ria.taraauthserver.config.properties.AuthenticationType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.util.List;

import static ee.ria.taraauthserver.config.properties.AuthenticationType.EUDI_WALLET;
import static ee.ria.taraauthserver.config.properties.AuthenticationType.ID_CARD;
import static ee.ria.taraauthserver.config.properties.AuthenticationType.MOBILE_ID;
import static ee.ria.taraauthserver.config.properties.AuthenticationType.SMART_ID;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TaraSessionTest {

    private final Logger taraSessionLogger = (Logger) LoggerFactory.getLogger(TaraSession.class);
    private final ListAppender<ILoggingEvent> logAppender = new ListAppender<>();

    @BeforeEach
    void setUp() {
        logAppender.start();
        taraSessionLogger.addAppender(logAppender);
    }

    @AfterEach
    void tearDown() {
        taraSessionLogger.detachAppender(logAppender);
    }

    @Test
    void setAuthFlowEndTime_throwsIllegalStateException_whenCalledTwice() {
        TaraSession session = new TaraSession("test-id");
        session.setAuthFlowEndTime(Instant.parse("2025-01-01T00:00:00Z"));
        assertThrows(IllegalStateException.class, () -> session.setAuthFlowEndTime(Instant.parse("2025-01-01T00:00:01Z")));
    }

    @Test
    void getAllowedAuthenticationMethodsList_defaultMethodDisabled_ignoredWithoutScopeWarning() {
        AuthConfigurationProperties taraProperties = createProperties(List.of(ID_CARD, MOBILE_ID, EUDI_WALLET));
        taraProperties.getAuthMethods().get(EUDI_WALLET).setEnabled(false);
        TaraSession.LoginRequestInfo loginRequestInfo = createLoginRequestInfo("openid idcard mid");

        List<AuthenticationType> allowedMethods = loginRequestInfo.getAllowedAuthenticationMethodsList(taraProperties);

        assertEquals(List.of(ID_CARD, MOBILE_ID), allowedMethods);
        assertEquals(List.of(), getLoggedWarnings());
    }

    @Test
    void getAllowedAuthenticationMethodsList_enabledDefaultMethodNotAllowedForClient_ignoredWithScopeWarning() {
        AuthConfigurationProperties taraProperties = createProperties(List.of(ID_CARD, SMART_ID, EUDI_WALLET));
        TaraSession.LoginRequestInfo loginRequestInfo = createLoginRequestInfo("openid idcard mid");

        List<AuthenticationType> allowedMethods = loginRequestInfo.getAllowedAuthenticationMethodsList(taraProperties);

        assertEquals(List.of(ID_CARD), allowedMethods);
        assertEquals(List.of(
                        "Requested scope value 'smartid' is not allowed, entry ignored!",
                        "Requested scope value 'eudi' is not allowed, entry ignored!"),
                getLoggedWarnings());
    }

    /**
     * All authentication methods are enabled.
     */
    private static AuthConfigurationProperties createProperties(List<AuthenticationType> defaultAuthenticationMethods) {
        AuthConfigurationProperties taraProperties = new AuthConfigurationProperties();
        taraProperties.setDefaultAuthenticationMethods(defaultAuthenticationMethods);
        for (AuthenticationType authenticationType : AuthenticationType.values()) {
            AuthMethodProperties authMethodProperties = new AuthMethodProperties();
            authMethodProperties.setEnabled(true);
            taraProperties.getAuthMethods().put(authenticationType, authMethodProperties);
        }
        return taraProperties;
    }

    /**
     * A login request that names no authentication method, so that the default ones apply.
     */
    private static TaraSession.LoginRequestInfo createLoginRequestInfo(String clientScope) {
        TaraSession.Client client = new TaraSession.Client();
        client.setScope(clientScope);
        TaraSession.LoginRequestInfo loginRequestInfo = new TaraSession.LoginRequestInfo();
        loginRequestInfo.setClient(client);
        loginRequestInfo.setRequestedScopes(List.of("openid"));
        return loginRequestInfo;
    }

    private List<String> getLoggedWarnings() {
        return logAppender.list.stream()
                .filter(event -> event.getLevel() == ch.qos.logback.classic.Level.WARN)
                .map(ILoggingEvent::getFormattedMessage)
                .toList();
    }
}
