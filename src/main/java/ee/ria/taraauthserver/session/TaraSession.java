package ee.ria.taraauthserver.session;

import com.fasterxml.jackson.annotation.JsonGetter;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import ee.ria.taraauthserver.authentication.RelyingParty;
import ee.ria.taraauthserver.authentication.smartid.SmartIdDeviceLinkSession;
import ee.ria.taraauthserver.config.properties.AuthConfigurationProperties;
import ee.ria.taraauthserver.config.properties.AuthenticationType;
import ee.ria.taraauthserver.config.properties.LevelOfAssurance;
import ee.ria.taraauthserver.config.properties.SPType;
import ee.ria.taraauthserver.config.properties.TaraScope;
import ee.ria.taraauthserver.error.ErrorCode;
import ee.ria.taraauthserver.error.exceptions.BadRequestException;
import ee.ria.taraauthserver.error.exceptions.InvalidLoginRequestException;
import ee.ria.taraauthserver.session.sid.devicelink.DeviceLinkAuthenticationSessionMapper;
import ee.ria.taraauthserver.session.sid.devicelink.DeviceLinkAuthenticationSessionRequestSurrogate;
import ee.ria.taraauthserver.session.update.TaraSessionUpdate;
import ee.sk.smartid.FlowType;
import ee.sk.smartid.RpChallenge;
import ee.sk.smartid.rest.dao.DeviceLinkAuthenticationSessionRequest;
import ee.sk.smartid.rest.dao.SessionStatus;
import eu.webeid.security.challenge.ChallengeNonce;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import lombok.SneakyThrows;
import lombok.ToString;
import lombok.Value;
import lombok.extern.slf4j.Slf4j;
import net.logstash.logback.util.StringUtils;
import org.apache.hc.core5.http.NameValuePair;
import org.apache.hc.core5.net.URIBuilder;
import org.apache.hc.core5.net.URLEncodedUtils;
import org.springframework.context.i18n.LocaleContextHolder;

import java.io.Serializable;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.URLEncoder;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static ee.ria.taraauthserver.config.properties.TaraScope.EMAIL;
import static ee.ria.taraauthserver.config.properties.TaraScope.PHONE;
import static ee.ria.taraauthserver.error.ErrorCode.INVALID_ACR_VALUE;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.Arrays.stream;
import static java.util.List.of;
import static java.util.stream.Collectors.toList;
import static net.logstash.logback.argument.StructuredArguments.array;
import static net.logstash.logback.argument.StructuredArguments.value;
import static net.logstash.logback.marker.Markers.append;
import static org.springframework.util.CollectionUtils.isEmpty;

@Slf4j
@Data
@RequiredArgsConstructor
public class TaraSession implements Serializable {
    public static final String TARA_SESSION = "tara.session";
    private final String sessionId;

    // NOTE: All field getters that should not be logged, must be annotated with @JsonIgnore
    @NonNull
    private TaraAuthenticationState state = TaraAuthenticationState.NOT_SET;
    private LoginRequestInfo loginRequestInfo;
    private LoginRequestInfo govSsoLoginRequestInfo;
    private SmartIdWeb2AppSession smartIdWeb2AppSession;
    private List<AuthenticationType> allowedAuthMethods;
    private AuthenticationResult authenticationResult;
    private List<LegalPerson> legalPersonList;
    private LegalPerson selectedLegalPerson;
    private String consentChallenge;
    private ChallengeNonce webEidChallengeNonce;
    private String chosenLanguage;
    @Getter(AccessLevel.NONE)
    @Setter(AccessLevel.NONE)
    private SmartIdQrCodeSession smartIdQrCodeSession;
    private FlowType smartIdFlowType;
    private EudiFlow eudiFlowType;
    private EudiSession eudiSession;
    /**
     * Ties the status polls of a same-device wait page to the login that rendered the page, so that a page left open
     * does not act on a later login of the same browser. Outlives {@link #eudiSession}: the page is told that its login
     * was completed. Not a credential, it is only compared together with the session cookie.
     */
    private String eudiWeb2AppPollToken;
    private Instant authFlowStartTime;
    @Setter(AccessLevel.NONE)
    private Instant authFlowEndTime;

    public void setAuthFlowEndTime(Instant endTime) {
        if (this.authFlowEndTime != null) {
            throw new IllegalStateException("authFlowEndTime already set");
        }
        this.authFlowEndTime = endTime;
    }

    public void setState(@NonNull TaraAuthenticationState newState) {
        if (state.equals(newState)) {
            return;
        }
        log.info("State: {} -> {}",
                value("tara.session.old_state", state.name()),
                value("tara.session.state", newState.name()));
        this.state = newState;
    }

    public void accept(TaraSessionUpdate update) {
        update.apply(this);
    }

    @JsonIgnore
    public boolean isEmailScopeRequested() {
        return isScopeRequested(EMAIL);
    }

    @JsonIgnore
    public boolean isPhoneNumberScopeRequested() {
        return isScopeRequested(PHONE);
    }

    public boolean isScopeRequested(TaraScope scope) {
        return Optional.of(this)
                .map(TaraSession::getLoginRequestInfo)
                .map(TaraSession.LoginRequestInfo::getRequestedScopes)
                .filter(scopes -> scopes.contains(scope.getFormalName()))
                .stream().findFirst().isPresent();
    }

    public void setSmartIdQrCodeSession(SmartIdDeviceLinkSession session) {
        if (session != null) {
            this.smartIdQrCodeSession = new SmartIdQrCodeSession(session);
        } else {
            this.smartIdQrCodeSession = null;
        }
    }

    public SmartIdDeviceLinkSession getSmartIdQrCodeSession() {
        if (this.smartIdQrCodeSession != null) {
            return this.smartIdQrCodeSession.toDomain();
        }
        return null;
    }

    @Data
    public static class AuthenticationResult implements Serializable {
        private String email;
        private String idCode;
        private String country = "EE";
        private String firstName;
        private String lastName;
        private String phoneNumber;
        private String subject;
        private LocalDate dateOfBirth;
        private AuthenticationType amr;
        private LevelOfAssurance acr; //TODO acr vs LevelOfAssurance vs loa, choose one
        private ErrorCode errorCode;
    }


    @Data
    @EqualsAndHashCode(callSuper = true)
    @RequiredArgsConstructor
    public static class IdCardAuthenticationResult extends AuthenticationResult {
        private String ocspUrl;
        private List<String> certificatePolicyOids;
    }

    @Data
    @EqualsAndHashCode(callSuper = true)
    @RequiredArgsConstructor
    public static class MidAuthenticationResult extends AuthenticationResult {
        private final String midSessionId;
    }

    @Data
    @EqualsAndHashCode(callSuper = true)
    @RequiredArgsConstructor
    public static class SidAuthenticationResult extends AuthenticationResult {
        private final String sidSessionId;
    }

    @Data
    @EqualsAndHashCode(callSuper = true)
    @RequiredArgsConstructor
    public static class EidasAuthenticationResult extends AuthenticationResult {
        private String relayState;
    }

    public static class EudiAuthenticationResult extends AuthenticationResult {
    }

    /**
     * A transaction of the EUDI wallet verifier. Plain JDK values only: the whole {@link TaraSession} is
     * binary-marshalled by Ignite.
     */
    @Data
    @NoArgsConstructor
    @AllArgsConstructor
    public static class EudiSession implements Serializable {

        /**
         * Identifies the transaction to the verifier and is the only credential needed to read the wallet response, so it
         * never leaves the server. Kept out of {@code toString()} and out of the JSON
         * serialisation of the session in the log.
         */
        @ToString.Exclude
        @JsonIgnore
        private String transactionId;
    }

    /**
     * How the wallet is reached.
     */
    public enum EudiFlow {
        /**
         * The wallet runs on the device of the browser, is opened by a link and returns to the browser by redirect.
         */
        WEB2APP,
        /**
         * The browser's Digital Credentials API passes the request to a wallet the user chooses, on this device or on
         * another one, and returns the wallet's response to the page.
         */
        DC_API
    }

    @Data
    public static class SmartIdWeb2AppSession implements Serializable {

        private String sessionId;
        private String sessionSecret;
        private String sessionToken;
        private String urlToken;
        private SessionStatus sessionStatus;

        @Getter(AccessLevel.NONE)
        @Setter(AccessLevel.NONE)
        private DeviceLinkAuthenticationSessionRequestSurrogate authenticationSessionRequest;

        public SmartIdWeb2AppSession(
                String sessionId,
                String sessionSecret,
                String sessionToken,
                DeviceLinkAuthenticationSessionRequest authenticationSessionRequest,
                String urlToken) {
            this.sessionId = sessionId;
            this.sessionSecret = sessionSecret;
            this.sessionToken = sessionToken;
            this.authenticationSessionRequest = DeviceLinkAuthenticationSessionMapper.toSurrogate(authenticationSessionRequest);
            this.urlToken = urlToken;
        }

        public DeviceLinkAuthenticationSessionRequest getAuthenticationSessionRequest() {
            return DeviceLinkAuthenticationSessionMapper.toRecord(authenticationSessionRequest);
        }

        public void setAuthenticationSessionRequest(DeviceLinkAuthenticationSessionRequest authenticationSessionRequest) {
            this.authenticationSessionRequest = DeviceLinkAuthenticationSessionMapper.toSurrogate(authenticationSessionRequest);
        }
    }

    @Data
    public static class LoginRequestInfo implements Serializable {

        public static final String APP_FLAG_NAME = "app";
        public static final String APP_FLAG_VALUE = "true";
        @NotNull
        @JsonProperty("challenge")
        private String challenge;

        private boolean isLoginChallengeExpired = false;

        @Valid
        @NotNull
        @JsonProperty("client")
        private Client client = new Client();

        @NotNull
        @JsonProperty("requested_scope")
        private List<String> requestedScopes = new ArrayList<>();

        @Valid
        @JsonProperty("oidc_context")
        private OidcContext oidcContext = new OidcContext();

        @NotNull
        @JsonProperty("request_url")
        private URL url;

        @JsonIgnore
        private String loginVerifierRedirectUrl;

        @JsonProperty("requested_at") //TODO AUT-1576 Add @NotNull and remove unnecessary check in AuthInitController
        private OffsetDateTime requestedAt;

        @JsonIgnore
        public String getOidcState() {
            return URLEncodedUtils.parse(url.getQuery(), UTF_8)
                    .stream()
                    .filter(p -> p.getName().equals("state"))
                    .map(NameValuePair::getValue)
                    .findFirst()
                    .orElse("not set");
        }

        @JsonIgnore
        public String getGovSsoChallenge() {
            return URLEncodedUtils.parse(url.getQuery(), UTF_8)
                    .stream()
                    .filter(p -> p.getName().equals("govsso_login_challenge"))
                    .map(NameValuePair::getValue)
                    .findFirst()
                    .orElse(null);
        }

        @JsonIgnore
        public String getRedirectUri() {
            return URLEncodedUtils.parse(url.getQuery(), UTF_8)
                    .stream()
                    .filter(p -> p.getName().equals("redirect_uri"))
                    .map(NameValuePair::getValue)
                    .findFirst()
                    .orElse("not set");
        }

        @JsonIgnore
        public String getUserCancelUri() {
            String redirectUri = getRedirectUri();
            String encodedState = URLEncoder.encode(getOidcState(), UTF_8);
            return redirectUri + "?error=user_cancel&error_description=User+canceled+the+authentication+process.&state=" + encodedState;
        }

        @JsonIgnore
        public String getClientId() {
            return Optional.of(this)
                    .map(TaraSession.LoginRequestInfo::getClient)
                    .map(TaraSession.Client::getClientId)
                    .orElse(null);
        }

        @JsonIgnore
        public Optional<OidcClient> getOidcClient() {
            return Optional.of(this)
                    .map(LoginRequestInfo::getClient)
                    .map(Client::getMetaData)
                    .map(MetaData::getOidcClient);
        }

        /**
         * @return the client's EUDI wallet registration certificate, empty when it is not set or blank
         */
        @JsonIgnore
        public Optional<String> getEudiRegistrationCertificate() {
            return getOidcClient()
                    .map(OidcClient::getEudiSettings)
                    .map(EudiSettings::getRegistrationCertificate)
                    .filter(registrationCertificate -> !registrationCertificate.isBlank());
        }

        @JsonIgnore
        public Optional<Institution> getInstitution() {
            return getOidcClient()
                    .map(TaraSession.OidcClient::getInstitution);
        }

        public List<AuthenticationType> getAllowedAuthenticationMethodsList(AuthConfigurationProperties taraProperties) {
            // Call `getAcr()` first as it has the side effect of validating the requested ACR and client settings ACR
            // combination.
            LevelOfAssurance requestAcr = getAcr();
            if (requestedScopes.contains(TaraScope.EIDASONLY.getFormalName())) {
                return List.of(AuthenticationType.EIDAS);
            }

            List<AuthenticationType> requestedAuthMethods = getRequestedAuthenticationMethodList(taraProperties);
            List<AuthenticationType> allowedAuthenticationMethodsList = requestedAuthMethods.stream()
                    .filter(method -> isAuthenticationMethodEnabled(method, taraProperties))
                    .filter(authMethod -> isAuthenticationMethodAllowedByLoa(authMethod, taraProperties, requestAcr))
                    .filter(this::isAuthenticationMethodAllowedByLegalPersonScope)
                    .collect(toList());

            log.debug("List of authentication methods to display on login page: {}",
                    array("tara.session.login_request_info.requested_scope", allowedAuthenticationMethodsList));
            return allowedAuthenticationMethodsList;
        }

        @JsonIgnore
        public LevelOfAssurance getAcr() {
            LevelOfAssurance loginRequestAcr = getLoginRequestAcr();
            LevelOfAssurance clientSettingsAcr = getClientSettingsAcr();
            if (loginRequestAcr != null && clientSettingsAcr != null) {
                if (loginRequestAcr != clientSettingsAcr) {
                    // TODO: Using BadRequestException here directly is definitely bad practice
                    throw new BadRequestException(INVALID_ACR_VALUE, "Requested acr_values must match configured minimum_acr_value");
                }
            }
            if (loginRequestAcr != null) {
                return loginRequestAcr;
            }
            if (clientSettingsAcr != null) {
                return clientSettingsAcr;
            }
            return null;
        }

        @JsonIgnore
        public LevelOfAssurance getLoginRequestAcr() {
            List<String> acrValues = Optional.of(this)
                    .map(TaraSession.LoginRequestInfo::getOidcContext)
                    .map(TaraSession.OidcContext::getAcrValues)
                    .orElse(null);
            if (acrValues == null || acrValues.isEmpty()) {
                return null;
            }
            if (acrValues.size() > 1) {
                throw new InvalidLoginRequestException("acrValues must contain only 1 value", this);
            }
            String acrName = acrValues.get(0);
            LevelOfAssurance acr = LevelOfAssurance.findByAcrName(acrName);
            if (acr == null) {
                throw new InvalidLoginRequestException("Unsupported acr value requested by client: '" + acrName + "'", this);
            }
            return acr;
        }

        @JsonIgnore
        public LevelOfAssurance getClientSettingsAcr() {
            String acrName = Optional.of(this)
                    .map(LoginRequestInfo::getClient)
                    .map(Client::getMetaData)
                    .map(MetaData::getMinimumAcrValue)
                    .orElse(null);
            if (acrName == null) {
                return null;
            }
            LevelOfAssurance acr = LevelOfAssurance.findByAcrName(acrName);
            if (acr == null) {
                log.error("Invalid ACR value '{}' configured for client", acrName);
            }
            return acr;
        }

        public boolean hasAppSupportSidWorkaroundFlag() {
            try {
                List<NameValuePair> queryParams = new URIBuilder(url.toString()).getQueryParams();
                return queryParams.stream()
                        .anyMatch(queryParam ->
                                APP_FLAG_NAME.equals(queryParam.getName()) &&
                                        APP_FLAG_VALUE.equalsIgnoreCase(queryParam.getValue()));
            } catch (URISyntaxException e) {
                log.warn("Unable to parse url '{}'", url);
                return false;
            }
        }

        private List<AuthenticationType> getRequestedAuthenticationMethodList(AuthConfigurationProperties taraProperties) {
            List<TaraScope> requestedTaraScopes = getRequestedTaraScopes();
            List<AuthenticationType> clientRequestedAuthMethods = stream(AuthenticationType.values())
                    .filter(authenticationType -> requestedTaraScopes.contains(authenticationType.getScope()))
                    .collect(toList());

            if (isEmpty(clientRequestedAuthMethods)) {
                return getAllowedDefaultAuthenticationTypes(taraProperties);
            } else {
                return clientRequestedAuthMethods;
            }
        }

        private List<AuthenticationType> getAllowedDefaultAuthenticationTypes(AuthConfigurationProperties taraProperties) {
            List<AuthenticationType> allowedAuthenticationTypes = new ArrayList<>();
            List<String> allowedScopes = of(client.getScope().split(" "));
            for (AuthenticationType authType : taraProperties.getDefaultAuthenticationMethods()) {
                // A disabled method is not offered whatever the client is allowed, so there is nothing to warn about.
                if (!isAuthenticationMethodEnabled(authType, taraProperties)) {
                    continue;
                }
                if (allowedScopes.contains(authType.getScope().getFormalName())) {
                    allowedAuthenticationTypes.add(authType);
                } else {
                    log.warn("Requested scope value '{}' is not allowed, entry ignored!",
                            value("tara.session.login_request_info.requested_scope", authType.getScope().getFormalName()));
                }
            }
            return allowedAuthenticationTypes;
        }

        private List<TaraScope> getRequestedTaraScopes() {
            List<TaraScope> allowedRequestedScopes = new ArrayList<>();
            List<String> allowedScopes = of(client.getScope().split(" "));
            for (String requestedScope : requestedScopes) {
                if (!allowedScopes.contains(requestedScope)) {
                    log.warn("Requested scope value '{}' is not allowed, entry ignored!",
                            value("tara.session.login_request_info.requested_scope", requestedScope));
                    continue;
                }
                TaraScope taraScope = TaraScope.getScope(requestedScope);
                if (taraScope == null) {
                    log.warn("Unsupported scope value '{}', entry ignored!",
                            value("tara.session.login_request_info.requested_scope", requestedScope));
                    continue;
                }
                allowedRequestedScopes.add(taraScope);
            }
            return allowedRequestedScopes;
        }

        // Legal person attributes are not supported with EUDI wallet authentication yet
        private boolean isAuthenticationMethodAllowedByLegalPersonScope(AuthenticationType authMethod) {
            return authMethod != AuthenticationType.EUDI_WALLET
                    || !requestedScopes.contains(TaraScope.LEGALPERSON.getFormalName());
        }

        // `LoginRequestInfo` should probably not have to deal with validating authentication methods
        private boolean isAuthenticationMethodAllowedByLoa(AuthenticationType authMethod, AuthConfigurationProperties taraProperties, LevelOfAssurance requestAcr) {

            if (authMethod == AuthenticationType.EIDAS) {
                return true;
            }
            if (requestAcr == null) {
                // TODO (AUT-2273): Should use default ACR instead of blindly allowing everything
                return true;
            }
            LevelOfAssurance authenticationMethodLoa = taraProperties.getAuthMethods().get(authMethod).getLevelOfAssurance();
            // TODO: This is definitely not the correct place for this validation
            if (authenticationMethodLoa == null) {
                throw new InvalidLoginRequestException(
                        "Level of assurance must be configured for authentication method: " + authMethod.getPropertyName() + ". Please check the application configuration.",
                        this
                );
            }

            if (authenticationMethodLoa.ordinal() < requestAcr.ordinal()) {
                log.warn(append("tara.session.login_request_info", this),
                        "Ignoring authentication method since it's level of assurance is lower than requested. Authentication method: {} with assigned LoA: {}, requested level of assurance: {}",
                        value("tara.session.login_request_info.authentication_method", authMethod),
                        value("tara.session.login_request_info.authentication_method_loa", authenticationMethodLoa),
                        value("tara.session.login_request_info.requested_loa", requestAcr));
                return false;
            }
            return true;
        }

        private boolean isAuthenticationMethodEnabled(AuthenticationType method, AuthConfigurationProperties taraProperties) {
            return taraProperties.getAuthMethods().get(method) != null && taraProperties.getAuthMethods().get(method).isEnabled();
        }
    }

    @Data
    public static class Client implements Serializable {
        @JsonProperty("client_id")
        @NotBlank
        @Size(max = 150)
        private String clientId;
        @Valid
        @JsonProperty("metadata")
        private MetaData metaData = new MetaData();
        @NotBlank
        @JsonProperty("scope")
        private String scope;

        @JsonIgnore
        public String getTranslatedShortName() {
            OidcClient oidcClient = getMetaData().getOidcClient();
            return getTranslatedValue(oidcClient.getShortNameTranslations());
        }

        @JsonIgnore
        public String getTranslatedName() {
            OidcClient oidcClient = getMetaData().getOidcClient();
            Map<String, String> nameTranslations = oidcClient.getNameTranslations();
            return getTranslatedValue(nameTranslations);
        }

        @JsonIgnore
        public String getLogo() {
            return Optional.of(getMetaData())
                    .map(MetaData::getOidcClient)
                    .map(TaraSession.OidcClient::getLogo)
                    .orElse(null);
        }

        private String getTranslatedValue(Map<String, String> translations) {
            String language = LocaleContextHolder.getLocale().getLanguage();
            if (translations.containsKey(language)) {
                return translations.get(language);
            }
            return translations.get(AuthConfigurationProperties.DEFAULT_LOCALE);
        }

    }

    @Data
    public static class OidcContext implements Serializable {
        @JsonProperty("acr_values")
        private List<String> acrValues;
        @JsonProperty("ui_locales")
        private List<String> uiLocales = new ArrayList<>();
    }

    @Data
    public static class MetaData implements Serializable {
        @Valid
        @JsonProperty("oidc_client")
        private OidcClient oidcClient = new OidcClient();
        @NotNull
        @JsonProperty("display_user_consent")
        private boolean displayUserConsent;
        @JsonProperty("minimum_acr_value")
        private String minimumAcrValue;
    }

    @Data
    public static class OidcClient implements Serializable {
        @JsonProperty("name_translations")
        private Map<String, String> nameTranslations = new HashMap<>();
        @JsonProperty("short_name_translations")
        private Map<String, String> shortNameTranslations = new HashMap<>();
        @Size(max = 1000)
        @JsonProperty("legacy_return_url")
        private String legacyReturnUrl;
        @JsonProperty("eidas_requester_id")
        private URI eidasRequesterId;
        @Valid
        @JsonProperty("institution")
        private Institution institution = new Institution();
        @JsonProperty("smartid_settings")
        private SmartIdSettings smartIdSettings;
        @JsonProperty("mid_settings")
        private MidSettings midSettings;
        @JsonProperty("eudi_settings")
        private EudiSettings eudiSettings;
        @JsonProperty("logo")
        private String logo;

        @JsonGetter("logo")
        public String getLogoSummary() {
            if (StringUtils.isBlank(logo)) {
                return logo;
            }
            return String.format("[%d] chars", logo.length());
        }
    }

    @Data
    public static class SmartIdSettings implements Serializable {
        @JsonProperty("relying_party_UUID")
        private String relyingPartyUuid;
        @JsonProperty("relying_party_name")
        private String relyingPartyName;
        @JsonProperty("should_use_additional_verification_code_check")
        private Boolean shouldUseAdditionalVerificationCodeCheck;

        @JsonIgnore
        public Optional<RelyingParty> getRelyingParty() {
            return RelyingParty.of(relyingPartyName, relyingPartyUuid);
        }

    }

    @Data
    public static class MidSettings implements Serializable {
        @JsonProperty("relying_party_UUID")
        private String relyingPartyUuid;
        @JsonProperty("relying_party_name")
        private String relyingPartyName;

        @JsonIgnore
        public Optional<RelyingParty> getRelyingParty() {
            return RelyingParty.of(relyingPartyName, relyingPartyUuid);
        }
    }

    /**
     * The verifier presents one access certificate to the wallet for all TARA clients, and puts the registration
     * certificate of the client the user logs in to into every request: the wallet shows from it which service asks for
     * the PID and for what purpose. A client allowed the {@code eudi} scope without a registration certificate cannot
     * use EUDI wallet authentication ({@code EUDI_CLIENT_NOT_REGISTERED}).
     */
    @Data
    public static class EudiSettings implements Serializable {
        /**
         * Wallet-Relying Party Registration Certificate: a JWS in compact serialization with the header {@code typ}
         * {@code rc-wrp+jwt}, sent to the verifier as is.
         */
        @JsonProperty("registration_certificate")
        private String registrationCertificate;
    }

    @Data
    public static class Institution implements Serializable {
        @NotBlank
        @JsonProperty("registry_code")
        private String registryCode;

        @NotNull
        @JsonProperty("sector")
        private SPType sector;
    }

    @ToString
    @EqualsAndHashCode
    @RequiredArgsConstructor
    @Getter
    public static class LegalPerson implements Serializable {
        private final String legalName;
        private final String legalPersonIdentifier;
    }

    @Value
    @AllArgsConstructor(access = AccessLevel.NONE)
    public static class SmartIdQrCodeSession implements Serializable {
        Instant startTime;
        /* `RpChallenge` does not implement `Serializable` and has a final field, which means Ignite is unable to
         * deserialize it. */
        @Getter(AccessLevel.NONE)
        private final byte[] rpChallengeBytes;
        private final String deviceLinkBase;
        private final String sessionId;
        private final String sessionToken;
        private final String sessionSecret;
        @Getter(AccessLevel.NONE)
        private final DeviceLinkAuthenticationSessionRequestSurrogate requestSurrogate;

        public SmartIdQrCodeSession(@NonNull SmartIdDeviceLinkSession domainObj) {
            this.startTime = domainObj.startTime();
            this.rpChallengeBytes = domainObj.rpChallenge().value();
            this.deviceLinkBase = domainObj.deviceLinkBase().toString();
            this.sessionId = domainObj.sessionId();
            this.sessionToken = domainObj.sessionToken();
            this.sessionSecret = domainObj.sessionSecret();
            this.requestSurrogate = DeviceLinkAuthenticationSessionMapper.toSurrogate(domainObj.request());
        }

        @SneakyThrows
        public SmartIdDeviceLinkSession toDomain() {
            return SmartIdDeviceLinkSession.builder()
                    .startTime(startTime)
                    .rpChallenge(new RpChallenge(rpChallengeBytes))
                    .request(DeviceLinkAuthenticationSessionMapper.toRecord(requestSurrogate))
                    .deviceLinkBase(new URI(deviceLinkBase))
                    .sessionId(sessionId)
                    .sessionToken(sessionToken)
                    .sessionSecret(sessionSecret)
                    .build();
        }

    }

    @JsonIgnore
    public TaraSession.Client getOriginalClient() {
        LoginRequestInfo govSsoLoginRequestInfo = getGovSsoLoginRequestInfo();
        if (govSsoLoginRequestInfo != null) {
            return govSsoLoginRequestInfo.getClient();
        }
        LoginRequestInfo loginRequestInfo = getLoginRequestInfo();
        if (loginRequestInfo != null) {
            return loginRequestInfo.getClient();
        }
        return null;
    }

    /**
     * Read from the TARA client only: EUDI wallet authentication is not offered in the GovSSO flow.
     */
    @JsonIgnore
    public Optional<String> getEudiRegistrationCertificate() {
        return Optional.ofNullable(getLoginRequestInfo())
                .flatMap(LoginRequestInfo::getEudiRegistrationCertificate);
    }

    @JsonIgnore
    public Boolean isAdditionalSmartIdVerificationCodeCheckNeeded() {
        return Optional.of(getOriginalClient())
                .map(TaraSession.Client::getMetaData)
                .map(TaraSession.MetaData::getOidcClient)
                .map(TaraSession.OidcClient::getSmartIdSettings)
                .map(TaraSession.SmartIdSettings::getShouldUseAdditionalVerificationCodeCheck)
                .orElse(true);
    }

    public Optional<RelyingParty> getSmartIdRelyingParty() {
        Optional<RelyingParty> govSsoClientRelyingParty =
                Optional.ofNullable(getGovSsoLoginRequestInfo())
                        .flatMap(LoginRequestInfo::getOidcClient)
                        .map(OidcClient::getSmartIdSettings)
                        .flatMap(SmartIdSettings::getRelyingParty);
        if (govSsoClientRelyingParty.isPresent()) {
            return govSsoClientRelyingParty;
        }
        return Optional.ofNullable(getLoginRequestInfo())
                .flatMap(LoginRequestInfo::getOidcClient)
                .map(OidcClient::getSmartIdSettings)
                .flatMap(SmartIdSettings::getRelyingParty);
    }

    public Optional<RelyingParty> getMobileIdRelyingParty() {
        Optional<RelyingParty> govSsoClientRelyingParty =
                Optional.ofNullable(getGovSsoLoginRequestInfo())
                        .flatMap(LoginRequestInfo::getOidcClient)
                        .map(OidcClient::getMidSettings)
                        .flatMap(MidSettings::getRelyingParty);
        if (govSsoClientRelyingParty.isPresent()) {
            return govSsoClientRelyingParty;
        }
        return Optional.ofNullable(getLoginRequestInfo())
                .flatMap(LoginRequestInfo::getOidcClient)
                .map(OidcClient::getMidSettings)
                .flatMap(MidSettings::getRelyingParty);
    }

}
