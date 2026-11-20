<img src="disain/assets/eu_regional_development_fund_horizontal.jpg" width="354" height="205" alt="European Union European Regional Development Fund logo">

# TARA login service

- [Overview](#overview)
- [Setting up the webapp](#build)
    * [Requirements](#build_requirements)
    * [Building the webapp](#building)
    * [Deploying the webapp](#deployment)
- [Configuration parameters](#configuration)
    * [Integration with Ory Hydra service](#hydra_integration_conf)
    * [Trusted TLS certificates](#tls_conf)
    * [Mobile-ID auth method](#mid_conf)
    * [Smart-ID auth method](#sid_conf)
    * [ID-card auth method](#esteid_conf)
    * [Eidas auth method](#eidas_conf)
    * [EUDI wallet auth method](#eudi_conf)
    * [Monitoring](#monitoring_conf)
    * [Legal person attributes](#legalperson_conf)
    * [Security and session management](#session_and_sec_conf)
        * [Ignite integration](#ignite_conf)
        * [Security and session management](#sec_conf)
    * [Logging](#logging_conf)
    * [Alerts](#alerts_conf)
- [APPENDIX](#api_docs)
    * [API specification](#api_docs)

<a name="overview"></a>
## Overview

TARA login service is a webapp that integrates with the [Ory Hydra OIDC server](https://github.com/ory/hydra) implementation. TARA login service provides [login](https://www.ory.sh/hydra/docs/concepts/login) and [consent](https://www.ory.sh/hydra/docs/concepts/login) flow implementations. Apache Ignite is used for session persistence between requests. 

The webapp provides implementation for following authentication methods:
* Estonian ID-card
* Estonian Mobile-ID
* Estonian Smart-ID
* Estonian EIDAS

<a name="build"></a>
## Building the webapp

<a name="build_requirements"></a>
### Requirements:

- Java (JDK 17+) runtime is required to build and run the webapp.
- [Docker](https://www.docker.com/) is required to package images, fonts, CSS and JavaScript using `npm` and `gulp`.
- [Maven](https://maven.apache.org/) is required to build and test the software.

<a name="build"></a>
### Building the webapp:

To build the software, execute the following commands in the current (TARA-Login) directory:

```shell
docker run --rm -v "${PWD}:/data" -w /data/disain -u $(id -u):$(id -g) node:14 sh -c 'npm install && node_modules/.bin/gulp build'
./mvnw clean package
```

For Git Bash on Windows:
```shell
MSYS_NO_PATHCONV=1 docker run --rm -v "${PWD}:/data" -w /data/disain node:14 sh -c 'npm install && node_modules/.bin/gulp build'
./mvnw clean package
```

You can find the compiled JAR file with embedded Tomcat in the target/ directory.

### Building Docker image

Follow the instructions above to build the webapp. After that, execute the following command to build a Docker image:
```shell
./mvnw spring-boot:build-image -DskipTests
```
The built image is named and tagged as "tara-login-server:latest" by default.
You can override it by using `-DimageName` parameter for Maven.

<a name="deploying"></a>
## Deploying the webapp

TARA login service is distributed as a JAR file with embedded Tomcat that can be deployed by just running the JAR with Java.

Example: to deploy the webapp using embedded Tomcat

1. Set the location of the configuration file (see chapter Configuration properties for further details):
    ```
    export JAVA_OPTS="$JAVA_OPTS -Dspring.config.additional-location=file:/etc/tara-login-server/application.yml"
    ```
2. Run tara-login.jar:
    ```
   java $JAVA_OPTS -jar tara-login.jar
   ```

<a name="configuration"></a>
## 1 TARA login service configuration properties

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.default-locale` | No | Locale that is used by default. Default `et` |
| `tara.default-authentication-methods` | No | default authentication methods. Example `ID_CARD, MOBILE_ID, SMART_ID, EIDAS, EUDI_WALLET` |
| `tara.error-report-email` | Yes | E-mail address where users can send error reports. Example `help@example.com` |
| `tara.auth-flow-timeout` | Yes | Duration till authentication flow timeout. Example `1800s` (30min) |
| `tara.site-origin` | Yes | Web page's [origin](https://developer.mozilla.org/en-US/docs/Glossary/Origin) (scheme (protocol), hostname (domain), and port) where user's browser accesses TARA service from. Used by Web eID and Smart ID Web2App authenticaton flows, and by EUDI wallet authentication: the same-device callback `${tara.site-origin}/auth/eudi/web2app/callback` and the origin of the Digital Credentials API requests, which must equal the address in the user's browser exactly (see [EUDI wallet auth method](#eudi_conf)). Example: https://example.com |
| `tara.govsso.self-service-url` | No | URL of the GovSSO end-user self-service page; shown as a link in the login UI. Example `https://enduserselfservice.example.com/` |


<a name="hydra_integration_conf"></a>
### 1.1 Integration with Ory Hydra service

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.hydra-service.login-url` | Yes | Url to initialize Ory Hydra OIDC server login process |
| `tara.hydra-service.accept-login-url` | Yes | Url to accept Ory Hydra OIDC server login request |
| `tara.hydra-service.reject-login-url` | Yes | Url to reject Ory Hydra OIDC server login request |
| `tara.hydra-service.accept-consent-url` | Yes | Url to accept Ory Hydra OIDC server consent |
| `tara.hydra-service.reject-consent-url` | Yes | Url to reject Ory Hydra OIDC server consent |
| `tara.hydra-service.health-url` | Yes | Ory Hydra service health url |
| `tara.hydra-service.request-timeout-in-seconds` | No | Ory Hydra service request timeout |
| `tara.hydra-service.max-connections-total` | No | Max connection pool size for hydra requests. Defaults to 50 |
| `govsso.hydra-service.login-url` | No | Url for requesting GovSSO Ory Hydra login request info |
| `govsso.hydra-service.client-id` | No | TARA client_id that GovSSO uses |

<a name="tls_conf"></a>
### 1.2 TLS configuration for outbound connections

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.tls.trust-store-location` | Yes | Location of the truststore. Path to the location of the trusted CA certificates. In case the certificate files are to be loaded from classpath, this path should be prefixed with `classpath:` (example: `classpath:tls-truststore.p12`). In case the certificate files are to be loaded from disk, this path should be prefixed with `file:` (exaple ``file:/etc/tara/tls-truststore.p12``).  |
| `tara.tls.trust-store-password` | Yes | Truststore password |
| `tara.tls.trust-store-type` | No | Truststore type (jks, pkcs12). Defaults to PKCS12 if not specified |
| `tara.tls.x-road-trust-store-location` | Yes | Location of the X-road truststore. Path to the location of the trusted CA certificates. In case the certificate files are to be loaded from classpath, this path should be prefixed with `classpath:` (example: `classpath:tls-truststore.p12`). In case the certificate files are to be loaded from disk, this path should be prefixed with `file:` (exaple ``file:/etc/tara/tls-truststore.p12``).  |
| `tara.tls.x-road-trust-store-password` | Yes | Truststore password |
| `tara.tls.x-road-key-store-location` | Yes | Location of the X-road keystore. In case the key files are to be loaded from classpath, this path should be prefixed with `classpath:` (example: `classpath:tls-keystore.p12`). In case the key files are to be loaded from disk, this path should be prefixed with `file:` (exaple ``file:/etc/tara/tls-keystore.p12``).  |
| `tara.tls.x-road-key-store-password` | Yes | Keystore password |
| `tara.tls.x-road-store-type` | No | Truststore type (jks, pkcs12). Defaults to PKCS12 if not specified |
| `tara.tls.default-protocol` | No | Default protocol (see the list of supported [values](https://docs.oracle.com/en/java/javase/17/docs/specs/security/standard-names.html#sslcontext-algorithms)). Defaults to `TLS` if not specified |
| `tara.tls.enabled-protocols` | No | List of enabled protocols (see the list of [standard names for protocols](https://docs.oracle.com/en/java/javase/17/docs/specs/security/standard-names.html#additional-jsse-standard-names)). Defaults to JVM specific configuration if not specified |
| `tara.tls.enabled-cipher-suites` | No | List of enabled cipher suites (see the list of [standard names for cipher suites](https://docs.oracle.com/en/java/javase/11/docs/specs/security/standard-names.html#jsse-cipher-suite-names)). Defaults to JVM specific configuration if not specified |

<a name="mid_conf"></a>
### 1.3 Mobile-ID auth method

Table 1.3.1 - Enabling Mobile-ID authentication

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.mobile-id.enabled` | No | Enable or disable Mobile-ID authentication method. Default `false` |

Table 1.3.2 - Assigning the Level of assurance to authentication method

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.mobile-id.level-of-assurance` | Yes | Level of assurance of this auth method. Example `HIGH` |


Table 1.3.3 - Integration with the [SK MID service](https://github.com/SK-EID/MID)

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.mobile-id.host-url` | Yes | Mobile-ID authentication service url |
| `tara.auth-methods.mobile-id.truststore-path` | Yes | Path to truststore file. Example. `file:src/test/resources/mobileid-truststore-test.p12` |
| `tara.auth-methods.mobile-id.truststore-type` | Yes | Type of the truststore from truststore-path. Example. `PKCS12` |
| `tara.auth-methods.mobile-id.truststore-password` | Yes | Password of the truststore from truststore-path. Example `changeit` |
| `tara.auth-methods.mobile-id.relying-party-uuid` | Yes | UUID from mobile id contract |
| `tara.auth-methods.mobile-id.relying-party-name` | Yes | Name from mobile id contract |
| `tara.auth-methods.mobile-id.display-text` | Yes | Text to be displayed in user's mobile device. Used as a fallback in case the OIDC client has not registered a short name. |
| `tara.auth-methods.mobile-id.hash-type` | Yes | Type of authentication hash. Possible values `SHA256, SHA384, SHA512` |
| `tara.auth-methods.mobile-id.connection-timeout-milliseconds` | No | Connection timeout of the MID authentication initiation request. Default `5000` |
| `tara.auth-methods.mobile-id.read-timeout-milliseconds` | No | Read timeout used for MID requests. Must be at least 5 seconds longer than MID long polling timeout. Default `35000` |
| `tara.auth-methods.mobile-id.long-polling-timeout-seconds` | No | Long polling timeout period used for MID session status requests. Default `30` |
| `tara.auth-methods.mobile-id.interval-between-session-status-queries-in-milliseconds` | No | Interval between Mobile-ID status polling queries (from UI to tara-login-service). Default `5000` |
| `tara.auth-methods.mobile-id.delay-initiate-mid-session-in-milliseconds` | No | Delay before initiating Mobile-ID session after verification code is displayed. Default `0` |
| `tara.auth-methods.mobile-id.delay-status-polling-start-in-milliseconds` | No | Delay before long polling. Default `500` |

<a name="sid_conf"></a>
### 1.4 Smart-ID auth method

Table 1.4.1 - Enabling Smart-ID authentication

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.smart-id.enabled` | No | Enable or disable Smart-ID authentication method. Default `false` |
| `tara.auth-methods.smart-id.web2app.enabled` | Yes | Enable or disable Smart-ID Web2App authentication flow. NB! This parameter has no effect if `tara.auth-methods.smart-id.enabled` is set to `false`. |
| `tara.auth-methods.smart-id.qr-code.enabled` | Yes | Enable or disable Smart-ID QR code authentication flow. NB! This parameter has no effect if `tara.auth-methods.smart-id.enabled` is set to `false`. |

Table 1.4.2 - Assigning the Level of assurance to authentication method

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.smart-id.level-of-assurance` | Yes | Level of assurance of this auth method. Example `HIGH` |


Table 1.4.3 - Integration with the [SK SID service](https://github.com/SK-EID/smart-id-documentation)

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.smart-id.host-url` | Yes | Smart-ID authentication service url |
| `tara.auth-methods.smart-id.schema-name` | Yes | Smart-ID service schema name. Must be either `smart-id-demo` for Smart-ID DEMO service or `smart-id` for Smart-ID LIVE service. |
| `tara.auth-methods.smart-id.trust-anchor-truststore.path` | Yes | Path to trust anchor truststore file. Trust anchor is the root CA which issues intermediate CA certificates (see `*.intermediate-ca-truststore-*` parameters below). Example. `file:src/test/resources/ocsp/sid-trust-anchor-truststore.p12` |
| `tara.auth-methods.smart-id.trust-anchor-truststore.type` | Yes | Type of the truststore from trust-anchor-truststore-path. Example: `PKCS12` |
| `tara.auth-methods.smart-id.trust-anchor-truststore.password` | Yes | Password of the truststore from trust-anchor-truststore-path. Example: `changeit` |
| `tara.auth-methods.smart-id.intermediate-ca-truststore.path` | Yes | Path to intermediate CA truststore file. Intermediate CA is the CA which issues personal certificates for Smart-ID users. Example: `file:src/test/resources/ocsp/sid-intermediate-ca-truststore.p12` |
| `tara.auth-methods.smart-id.intermediate-ca-truststore.type` | Yes | Type of the truststore from intermediate-ca-truststore-path. Example: `PKCS12` |
| `tara.auth-methods.smart-id.intermediate-ca-truststore.password` | Yes | Password of the truststore from intermediate-ca-truststore-path. Example: `changeit` |
| `tara.auth-methods.smart-id.relying-party-uuid` | Yes | UUID from RIA smart id contract |
| `tara.auth-methods.smart-id.relying-party-name` | Yes | Name from RIA smart id contract |
| `tara.auth-methods.smart-id.display-text` | Yes | Text to be displayed in user's mobile device. Used as a fallback in case the OIDC client has not registered a short name. |
| `tara.auth-methods.smart-id.connection-timeout-milliseconds` | No | Connection timeout of the SID session status requests. Default `5000` |
| `tara.auth-methods.smart-id.read-timeout-milliseconds` | No | Read timeout used for SID requests. Must be at least 5 seconds longer than SID long polling timeout. Default `35000` |
| `tara.auth-methods.smart-id.long-polling-timeout-milliseconds` | No | Long polling timeout period used for SID session status requests. Default `30000` |
| `tara.auth-methods.smart-id.delay-initiate-sid-session-in-milliseconds` | No | Delay before initiating Smart-ID session after verification code is displayed. Default `3000` |
| `tara.auth-methods.smart-id.delay-status-polling-start-in-milliseconds` | No | Delay before long polling. Default `500` |
| `tara.auth-methods.smart-id.allowed-countries` | No | List of ISO 3166-1 alpha-2 country codes that are allowed to use Smart-ID QR and Web2App flows. If the list is empty, all countries are allowed. Example `EE, LV, LT` Default `EE` |

Table 1.4.4 - Smart-ID Web2App flow settings

| Parameter | Mandatory | Description, example |
| :-------- | :-------- | :--------------------|
| `tara.auth-methods.smart-id.web2app.frontend-polling-interval-in-milliseconds` | No | Interval between status polling queries in Smart-ID Web2App flow (from UI to tara-login-service). Default `1000` |
| `tara.auth-methods.smart-id.web2app.custom-callback.enabled` | No | Enable or disable setting custom Web2App callback URLs for specific clients |
| `tara.auth-methods.smart-id.web2app.custom-callback.clients[].client-id` | Yes | The client application client ID |
| `tara.auth-methods.smart-id.web2app.custom-callback.clients[].callback-url` | Yes | The URL which the Smart-ID application should open after successful authentication |
| `tara.auth-methods.smart-id.web2app.custom-callback.clients[].authentication-request-app-flag-required` | No | If set to `true`, the custom callback URL will only be used if the authentication request has query parameter `app=true`. Defaults to `false` |


<a name="esteid_conf"></a>
### 1.5 ID-card auth method

ID-card authentication has been implemented using Web eID, which consists of a JavaScript library, a browser plugin and the native application to access the ID-card.

Table 1.5.1 - Enabling ID-card authentication

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.id-card.enabled` | No | Enable or disable ID-card authentication method. Default `false` |


Table 1.5.2 - Assigning the Level of assurance to authentication method

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.id-card.level-of-assurance` | Yes | Level of assurance of this auth method. Allowed values: `HIGH`, `SUBSTANTIAL`, `LOW`. |

Table 1.5.3 - Configuring truststore for issuer certificates

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.id-card.issuer-truststore.path` | Yes | Path to truststore file. Example `file:src/test/resources/issuer-truststore-test.p12` |
| `tara.auth-methods.id-card.issuer-truststore.type` | Yes | Type of the truststore from truststore path. Example `PKCS12` |
| `tara.auth-methods.id-card.issuer-truststore.password` | Yes | Password of the truststore from truststore path. Example `changeit` |

Table 1.5.4 - OCSP configuration

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.id-card.ocsp.enabled` | No | Enable or disable OCSP. Default `true` |
| `tara.auth-methods.id-card.ocsp.allowed-response-time-skew` | No | Max time skew when checking OCSP response age. Default `15m`. See [longer description](https://github.com/web-eid/web-eid-authtoken-validation-java/blob/v3.2.0/README.md?plain=1#L305). |
| `tara.auth-methods.id-card.ocsp.primary-server-this-update-max-age` | No | Max age for OCSP response from primary server. Default `2m`. See [longer description](https://github.com/web-eid/web-eid-authtoken-validation-java/blob/v3.2.0/README.md?plain=1#L306). |
| `tara.auth-methods.id-card.ocsp.fallback-server-this-update-max-age` | No | Max age for OCSP response from fallback server. Default `24h`. TODO Add a link after Web eID documentation update. |
| `tara.auth-methods.id-card.ocsp.request-timeout` | No | Max timeout for OCSP request. Default `3s`. See [longer description](https://github.com/web-eid/web-eid-authtoken-validation-java/blob/v3.2.0/README.md?plain=1#L302). |

Table 1.5.5 - Configuring truststore for OCSP responder certificates

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.id-card.ocsp.responder-truststore.path` | Yes | Path to OCSP responder truststore file. Example `file:src/test/resources/ocsp-responder-truststore-test.p12` |
| `tara.auth-methods.id-card.ocsp.responder-truststore.type` | Yes | Type of the OCSP responder truststore from truststore path. Example `PKCS12` |
| `tara.auth-methods.id-card.ocsp.responder-truststore.password` | Yes | Password of the OCSP responder truststore from truststore path. Example `changeit` |

Table 1.5.6 - Explicit configuration of the primary OCSP server retry mechanism.
See [more](https://resilience4j.readme.io/docs/retry#create-and-configure-retry) for longer parameter descriptions.

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.id-card.ocsp.retry.wait-duration` | No | A fixed wait duration between retry attempts. Default `500ms` |
| `tara.auth-methods.id-card.ocsp.retry.max-attempts` | No | The maximum number of attempts (including the initial call as the first attempt). Default `2` |

Table 1.5.7 - Explicit configuration of the circuit breaker.
See [more](https://resilience4j.readme.io/docs/circuitbreaker#create-and-configure-a-circuitbreaker) for longer
parameter descriptions.

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.id-card.ocsp.circuit-breaker.sliding-window-size` | No | Configures the size of the sliding window which is used to record the outcome of calls when the CircuitBreaker is closed. Default `100` |
| `tara.auth-methods.id-card.ocsp.circuit-breaker.minimum-number-of-calls` | No | Configures the minimum number of calls which are required (per sliding window period) before the CircuitBreaker can calculate the error rate or slow call rate. Default `100` |
| `tara.auth-methods.id-card.ocsp.circuit-breaker.failure-rate-threshold` | No | Configures the failure rate threshold in percentage. Default `50` |
| `tara.auth-methods.id-card.ocsp.circuit-breaker.permitted-number-of-calls-in-half-open-state` | No | Configures the number of permitted calls when the CircuitBreaker is half open. Default `10` |
| `tara.auth-methods.id-card.ocsp.circuit-breaker.wait-duration-in-open-state` | No | 	The time that the CircuitBreaker should wait before transitioning from open to half-open. Default `60s` |

Table 1.5.8 - Explicit configuration of the certificate chains

The webapp allows multiple sets of certificate chain configurations to be defined by using the
`tara.auth-methods.id-card.ocsp.certificate-chains[{index}]` notation.

Each certificate chain configuration can contain the following set of properties:

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.id-card.ocsp.certificate-chains[0].issuer-dn` | Yes | Required issuer DN. Example `CN=Test ESTEID2025, organizationIdentifier=NTREE-17066049, O=Zetes Estonia OÜ, C=EE` |
| `tara.auth-methods.id-card.ocsp.certificate-chains[0].primary-server` | Yes | Required primary OCSP server. |
| `tara.auth-methods.id-card.ocsp.certificate-chains[0].first-fallback-server` | No | Optional first fallback OCSP server. |
| `tara.auth-methods.id-card.ocsp.certificate-chains[0].second-fallback-server` | No | Optional second fallback OCSP server. |

Table 1.5.8.1 - Configuration that applies to both primary and fallback OCSP servers.

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.id-card.ocsp.certificate-chains[0].{primary-server\|first-fallback-server\|second-fallback-server}.nonce-enabled` | No |  Determines whether the OCSP nonce extension is enabled. When enabled a random nonce is sent with the OCSP request and verified in response. Default `true` |

Table 1.5.8.2 - Configuration that applies to fallback OCSP servers.

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.id-card.ocsp.certificate-chains[0].{first-fallback-server\|second-fallback-server}.url` | Yes | Required OCSP server URL. Example `http://ocsp.sk.ee/` |
| `tara.auth-methods.id-card.ocsp.certificate-chains[0].{first-fallback-server\|second-fallback-server}.responder-subject-dn` | No | Responder certificate's subject DN. Example `C=EE, O=Information System Authority, CN=local-ocsp` |
| `tara.auth-methods.id-card.ocsp.certificate-chains[0].{first-fallback-server\|second-fallback-server}.enabled-for-eidas-proxy` | No | Enables this fallback OCSP server in the eIDAS proxy flow. Set to `false` for CRL-based fallback servers. Default `true`. |

Example: using SK's AIA OCSP as the primary service, SK's commercial OCSP (with subscription only) as the first fallback
and CRLs as the second fallback:

````
tara:
  auth-methods:
    id-card:
      enabled: true
      level-of-assurance: HIGH
      issuer-truststore:
        truststore-path: file:src/test/resources/issuer-truststore-test.p12
        truststore-type: PKCS12
        truststore-password: changeit
      ocsp:
        enabled: true
        responder-truststore:
          truststore-path: file:src/test/resources/ocsp-responder-truststore-test.p12
          truststore-type: PKCS12
          truststore-password: changeit
        allowed-response-time-skew: 15m
        primary-server-this-update-max-age: 2m
        fallback-server-this-update-max-age: 24h
        request-timeout: 3s
        retry:
          wait-duration: 500ms
          max-attempts: 2
        circuit-breaker:
          sliding-window-size: 100
          minimum-number-of-calls: 100
          failure-rate-threshold: 50
          permitted-number-of-calls-in-half-open-state: 10
          wait-duration-in-open-state: 60s
        certificate-chains:
          - issuer-dn: C=EE, O=SK ID Solutions AS, organizationIdentifier=NTREE-10747013, CN=TEST of ESTEID2018
            primary-server:
              url: http://aia.demo.sk.ee/esteid2018
            first-fallback-server:
              url: http://ocsp.sk.ee/
            second-fallback-server:
              url: https://ocspcrl:14443/ocsp/test_esteid2018
              responder-subject-dn: C=EE, O=Information System Authority, CN=local-ocsp
````

Table 1.5.9 - Configuration for eIDAS proxy filter.

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.id-card.filter-for-eidas-proxy.client-id` | No | OIDC `client_id` treated as the eIDAS proxy. Activates the certificate policy OID filter and skips fallback OCSP servers marked `enabled-for-eidas-proxy: false`. Example `eidas-proxy` |
| `tara.auth-methods.id-card.filter-for-eidas-proxy.allowed-policy-oids` | No | Certificate policy OIDs allowed for logins from the eIDAS proxy client. Default empty list. Example `["1.3.6.1.4.1.51361.1.1.1"]` |

<a name="eidas_conf"></a>
### 1.6 Eidas auth method

Table 1.6.1 - Enabling Eidas authentication

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.eidas.enabled` | No | Enable or disable Eidas authentication method. Default `false` |

Table 1.6.2 - Assigning the Level of assurance to authentication method

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.eidas.client-url` | Yes | Eidas client url. Example. `https://eidas-client:8889` |
| `tara.auth-methods.eidas.refresh-countries-interval-in-milliseconds` | No | How often allowed countries are requested from Eidas client. Default. `300000` |
| `tara.auth-methods.eidas.request-timeout-in-seconds` | No | Eidas client request timeout. Default. `3` |
| `tara.auth-methods.eidas.read-timeout-in-seconds` | No | Eidas client read timeout. Default. `3` |
| `tara.auth-methods.eidas.max-connections-total` | No | Max connection pool size for eidas client requests. Defaults to `50` |
| `tara.auth-methods.eidas.relay-state-cache-duration-in-seconds` | No | How long eIDAS SAML relay state entries are kept in the cache. Default `300` |
| `tara.auth-methods.eidas.script-hash` | No | hash to allow inline javascript for eidas redirect. Default. `sha256-8lDeP0UDwCO6/RhblgeH/ctdBzjVpJxrXizsnIk3cEQ=` |

<a name="eudi_conf"></a>
### 1.7 EUDI wallet auth method

EUDI wallet authentication uses [OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html) with the [OpenID4VC High Assurance Interoperability Profile 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html). The protocol with the wallet is run by the EU reference verifier [eudi-srv-verifier-endpoint](https://github.com/eu-digital-identity-wallet/eudi-srv-verifier-endpoint), called *the verifier* below. The login service talks only to the verifier's backend API; the user's wallet presents a Person Identification Data (PID) credential in ISO/IEC 18013-5 mdoc format.

There are two flows. Each is completed only in the browser session that started the login.

* **Same-device** (`POST /auth/eudi/web2app/init`) - for a wallet app on the device of the browser. TARA shows the verifier's `authorization_request_uri` as a link. The wallet fetches the signed request object from the verifier (`GET /wallet/request.jwt/{requestId}`), posts its encrypted response there (`POST /wallet/direct_post/{requestId}`), and the verifier answers the wallet with the redirect URI `${origin}/auth/eudi/web2app/callback?response_code=...`, in which it has replaced `{RESPONSE_CODE}` with a fresh random response code. The wallet opens it in the browser (usually in a new tab). `GET /auth/eudi/web2app/callback?response_code=...` completes the login only when the browser holds the TARA session cookie of that login and the verifier returns the wallet response for that response code. The verifier compares the response code only when one is sent, so a callback without a well-formed response code fails with `EUDI_CALLBACK_INVALID` without asking the verifier, and the code is always sent. The callback sets `Referrer-Policy: no-referrer`. The page that showed the link polls `GET /auth/eudi/web2app/poll` about once a second while it is visible: the answer is `PENDING` while the login waits, `COMPLETED` once the callback has completed it, and `ENDED` when there is no session (both a failed and a finished login invalidate it) or when the session is that of another login. The page sends the `pollToken` it was rendered with, so a wait page left open in one tab neither reads nor ends a login started later in another tab of the same browser: a poll with a missing or a different token is answered with `ENDED` and leaves the session as it is. The poll never completes a login; it fails it when the verifier's event log reports a rejected wallet response or an expired transaction, or when `presentation-timeout-in-seconds` has passed. A poll that gets no answer (a network error, a request timeout of 25 seconds, or HTTP 408, 502, 503 or 504 that is not TARA's own error) says nothing about the login, so the page keeps polling and shows a general error only after such polls have failed for 60 seconds while the page was visible. TARA's own error, which carries an `incident_nr` and is answered with 502 when the verifier fails, has ended the login and is shown at once.
* **Digital Credentials API** (`POST /auth/eudi/dc-api/init`) - the only way to use a wallet on another device, and an alternative on a mobile device. The verifier returns a request object signed with its access certificate and bound to the site origin. The page passes it to the browser with `navigator.credentials.get({mediation: 'required', digital: {requests: [{protocol: 'openid4vp-v1-signed', data: {request}}]}})` (OpenID4VP 1.0, Appendix A); the browser lets the user choose a wallet on this device, or on a phone that it reaches with its own proximity-checked cross-device transport. The page posts the wallet's encrypted response to `POST /auth/eudi/dc-api/response` (JSON `{"response": "<JWE>"}`, CSRF header), TARA hands it to the verifier, which decrypts and validates it, reads the wallet response and answers `204`; the page then continues to `/auth/accept`. The wallet never contacts the verifier, so this flow needs none of the verifier's routes to be public. When the user closes the browser's dialog the page lets them try again; any other failure of `navigator.credentials.get()` is reported to `POST /auth/eudi/dc-api/error` and fails the login with `EUDI_DC_API_ERROR`. A wallet error given to the page (`{"error": "<code>"}`) ends the login without calling the verifier. A wallet error inside the encrypted response is decrypted by the verifier, which stores it as the wallet response, so TARA reads it like a presentation and fails the login with it.

`POST /auth/eudi/web2app/cancel` and `POST /auth/eudi/dc-api/cancel` end the login and return to the login page. The verifier has no API to cancel a transaction; it expires there.

The login page decides in the browser which flow to offer: on a mobile device the same-device button, with the Digital Credentials API as a second option when the browser supports it (`DigitalCredential` exists and allows the protocol `openid4vp-v1-signed`); on other devices the Digital Credentials API when the browser supports it, otherwise a text asking the user to open the page on the device where the wallet is installed or to use a web browser that supports digital credentials. A flow that is disabled in the configuration is not offered.

The login service calls the verifier's backend API, always with `Accept: application/json`:

* `POST /ui/presentations/v2` starts a same-device transaction. The body carries a DCQL query for one PID in ISO/IEC 18013-5 mdoc format (`mso_mdoc`, `doctype_value` `eu.europa.ec.eudi.pid.1`) with the data elements `family_name`, `given_name`, `birth_date`, `personal_administrative_number` and `issuing_country` of the namespace `eu.europa.ec.eudi.pid.1`, a nonce of 32 random bytes, `response_mode` `direct_post.jwt`, `jar_mode` `by_reference`, `request_uri_method` `get`, `profile` `haip`, the `authorization_request_scheme`, the client's `registration_certificate` and the redirect URI template `${origin}/auth/eudi/web2app/callback?response_code={RESPONSE_CODE}`. TARA keeps the returned `transaction_id` and `client_id`.
* `POST /ui/presentations/dc-api` starts a Digital Credentials API transaction with the same DCQL query, a nonce, `origin` and `expected_origins` (the site origin) and `registration_certificate`. The verifier always signs the request object and requires the response encrypted. TARA keeps the returned `transaction_id`; only the signed `request` goes to the page.
* `POST /ui/presentations/{transactionId}/dc-api` (form field `response`) hands the browser's encrypted response to the verifier; it answers an accepted response with an empty `200`, a rejected one with `400` and its error code.
* `GET /ui/presentations/{transactionId}/events` is the only place where the verifier reports that it has accepted a wallet response (`Wallet response posted`), rejected one (`Wallet failed to post response`) or let the transaction expire (`Presentation expired`). Reading it changes nothing in the verifier. The same-device poll reads it.
* `GET /ui/presentations/{transactionId}[?response_code=...]` returns the wallet response: the presentation (`vp_token`) or the OAuth error of the wallet. TARA reads it once per login, with the response code in the same-device flow and without one in the Digital Credentials API flow (whose transactions have no response code).

Request and response bodies of the verifier are never logged: they carry the nonce, the transaction id, the request object and the presented PID. Transaction ids are logged in full, like the session ids of Mobile-ID and Smart-ID, so the logs must be protected like the verifier's backend API; the transaction id is not part of the TARA session that is written to the log, and the nonce is not kept in the session at all. The transaction id is, however, part of the URL path of every call to the verifier (`/ui/presentations/{transactionId}...`), so anything that records the URLs of outgoing requests (APM agents, forward proxies, network captures) records it as well. Of a rejection by the verifier only its error code and the document errors named in its description are logged (e.g. `vp_token is not valid [InvalidIssuerSignature]`). The transaction id is removed from the TARA session once the login is completed.

**Registration certificate.** The verifier presents one access certificate (and one `x509_hash` client identifier) to the wallet for all TARA clients. It puts the Wallet-Relying Party Registration Certificate of the client the user logs in to into every request object (`verifier_info`); the wallet can show from it which service asks for the PID and for what purpose. The certificate is stored per client in the client's metadata (`metadata.oidc_client.eudi_settings.registration_certificate`, a JWS in compact serialization with the header `typ` `rc-wrp+jwt`, managed in the admin service) and sent to the verifier as is with every transaction. A client without one cannot use EUDI wallet authentication: the login fails with `EUDI_CLIENT_NOT_REGISTERED` before the verifier is called. The verifier also refuses a certificate that is not a JWS with that `typ`, with an EC key in `x5c` that verifies its signature, or whose header marks any parameter other than `b64` as critical; that also fails with `EUDI_CLIENT_NOT_REGISTERED`.

**Verification.** The verifier validates a presentation before it accepts it: it decrypts the response with the key of the transaction and checks that the status of the `DeviceResponse` is OK and, for each of its documents, the issuer signature of the mobile security object with the key of the issuer's `x5chain` certificate (EC keys only), that its trust validator trusts the issuer's certificate chain (see PID issuer trust below), the validity period (`validFrom`, `validUntil`), that the document type equals the one in the mobile security object, the digests of the issuer-signed data elements, the device signature with the device key of the mobile security object over the session transcript of the transaction (the nonce, the response encryption key and the verifier's client id and response URI in the same-device flow, the site origin in the Digital Credentials API flow; a device MAC is not accepted), that the document type is classified, and, when the credential has one, its token status list entry. The login service does not verify the presentation again: it only decodes the `DeviceResponse` the verifier returns, with the `dss-mdoc` module of the [DSS library](https://github.com/esig/dss) (a presentation that cannot be decoded fails the login with `EUDI_INTERNAL_ERROR`), so the data elements it reads are as trustworthy as the verifier and the connection to it. The verifier's backend API is not authenticated, so the verifier must be reachable only by the login service (see below). The verifier does not check the answer against the query, so the login service checks that `vp_token` carries exactly one presentation of the requested credential, that it has exactly one document, that its document type is `eu.europa.ec.eudi.pid.1` and that all five data elements are present among the issuer-signed ones of the namespace `eu.europa.ec.eudi.pid.1` as non-blank text strings, `issuing_country` is an ISO 3166-1 alpha-2 code and `birth_date` is an ISO date; otherwise the login fails with `EUDI_PRESENTATION_REJECTED`. Data elements signed only by the device are not read.

The PID is mapped as follows: `idCode` = `personal_administrative_number`, `country` = `issuing_country`, subject = `issuing_country` + `personal_administrative_number` (e.g. `EE47101010033`), `firstName` = `given_name`, `lastName` = `family_name`, `dateOfBirth` = `birth_date`, amr `eudi`, acr = `level-of-assurance`.

A failure is answered with the standard error JSON (non-2xx) and shown on the page. A wallet error `access_denied` fails the login with `EUDI_USER_CANCEL`, any other wallet error with `EUDI_PRESENTATION_REJECTED`. A presentation the verifier rejects fails the login with `EUDI_PRESENTATION_REJECTED`, a Digital Credentials API response it cannot decrypt or no longer accepts with `EUDI_CALLBACK_INVALID`. When the verifier cannot be reached or answers unexpectedly, the login fails with `EUDI_INTERNAL_ERROR`, except that a same-device poll that cannot read the event log leaves the login waiting. In the same-device flow the request object can be fetched only once, so a link preview that fetches the wallet link spoils the transaction; the user cancels and starts again.

EUDI wallet authentication is not offered in the GovSSO flow, nor when the `legalperson` scope is requested.

Table 1.7.1 - Enabling EUDI wallet authentication

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.eudi-wallet.enabled` | No | Enable or disable EUDI wallet authentication method. Default `false` |
| `tara.auth-methods.eudi-wallet.web2app.enabled` | No | Enable or disable the same-device flow. It needs the verifier's two `/wallet/` routes to be reachable by wallets. Default `true` |
| `tara.auth-methods.eudi-wallet.dc-api.enabled` | No | Enable or disable the Digital Credentials API flow. At least one of the two flows must be enabled. Default `true` |

Table 1.7.2 - Assigning the Level of assurance to authentication method

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.eudi-wallet.level-of-assurance` | Yes | Level of assurance of this auth method. Allowed values: `HIGH`, `SUBSTANTIAL`, `LOW`. Mandatory when the method is enabled, otherwise the application does not start. Neither the verifier nor the PID carries a level of assurance. Example `HIGH` |

Table 1.7.3 - Integration with the verifier

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.auth-methods.eudi-wallet.verifier-url` | Yes | Base URL of the verifier's backend API. A trailing slash is ignored. Example `http://eudi-verifier:8080` |
| `tara.auth-methods.eudi-wallet.authorization-request-scheme` | No | Scheme of the wallet link of the same-device flow. Default `openid4vp` |
| `tara.auth-methods.eudi-wallet.presentation-timeout-in-seconds` | No | Time from starting a transaction until the wallet response must have been obtained, after which the login fails with `EUDI_TIMEOUT`. Must be shorter than `spring.session.timeout` (checked at start-up) and than the verifier's `VERIFIER_MAXAGE`. Default `180` |
| `tara.auth-methods.eudi-wallet.connection-timeout-milliseconds` | No | Connection timeout of verifier requests. Default `5000` |
| `tara.auth-methods.eudi-wallet.read-timeout-milliseconds` | No | Read timeout of verifier requests. Default `10000` |
| `tara.auth-methods.eudi-wallet.max-connections-total` | No | Max connection pool size for verifier requests. Default `50` |

`tara.site-origin` must be `https` (checked at start-up): the verifier accepts only `https` redirect URIs by default (`verifier.allowedRedirectUriSchemes`), and browsers offer the Digital Credentials API only to secure origins. The login service sends its origin (scheme, host and a non-default port, without path or trailing slash) to the verifier as the Digital Credentials API `origin`, which the wallet signs into the presentation (it is part of the session transcript that the device signature covers), so it must be exactly the address the user's browser shows for the login page.

PID issuer trust: the login service does not configure or check which PID issuers are trusted, and it sends no trust anchors (`issuer_chain`) with a transaction, because they would replace the check described here. The verifier asks a trust validator ([eudi-srv-trust-validator](https://github.com/eu-digital-identity-wallet/eudi-srv-trust-validator), `VERIFIER_TRUSTVALIDATOR_SERVICEURL`) about the certificates of the issuer's `x5chain` and accepts the PID only when the answer is that they are trusted; a PID of an issuer that is not trusted fails the login with `EUDI_PRESENTATION_REJECTED`. When the trust validator cannot be reached or fails, the verifier answers the wallet's response with an internal error and records no event: the Digital Credentials API flow then fails with `EUDI_INTERNAL_ERROR` and the same-device flow with `EUDI_TIMEOUT`. **A verifier without a trust validator accepts a PID of any issuer.** The trust validator takes its trust anchors from a list of PID providers (an ETSI TS 119 602 List of Trusted Entities, or an EU List of Trusted Lists). With a List of Trusted Entities it trusts a chain when it leads to a certificate the list names under the PID issuance service type, the signing certificate fits the PID signing certificate profile of ETSI TS 119 412-6 (among others the QcType statement `id-etsi-qct-pid`, a certificate policy and the authority information access extension) and no certificate of the chain is revoked: it fetches the CRL named in the certificate and does not trust a certificate whose revocation status it cannot determine.

Timeouts: `presentation-timeout-in-seconds` < `VERIFIER_MAXAGE` (after which the verifier no longer accepts a wallet response for the transaction) and `presentation-timeout-in-seconds` < `spring.session.timeout` (otherwise the TARA session expires first, and the login ends without an error and without a failure record in the statistics log). The verifier's packaged `VERIFIER_MAXAGE` is more than four days, so it must always be set, e.g. `PT5M` with the default `presentation-timeout-in-seconds` of 180 and `spring.session.timeout` of 300 seconds.

Table 1.7.4 - Verifier configuration the login service relies on

| Verifier environment variable | Value, reason |
| :---------------- | :----------------|
| `VERIFIER_PUBLICURL` | The https URL under which wallets reach the verifier's `/wallet/request.jwt/` and `/wallet/direct_post/` routes (same-device flow) |
| `VERIFIER_CLIENTIDPREFIX` | `x509_hash`, required by the Digital Credentials API flow and by the `haip` profile |
| `VERIFIER_ORIGINALCLIENTID` | base64url (no padding) of the SHA-256 of the DER encoding of the access certificate; the verifier does not compute it and does not start when it differs |
| `VERIFIER_ACCESS_CERTIFICATE_KEYSTORE`, `..._KEYSTORE_TYPE`, `..._KEYSTORE_PASSWORD`, `..._ALIAS`, `..._PASSWORD`, `..._SIGNING_ALGORITHM` | The access certificate (not self-signed) and its key, which sign the request object. The keystore location needs the `file:` prefix. The signing algorithm has no default and must fit the key, e.g. `ES256` for a P-256 key |
| `VERIFIER_INTENDEDUSES` | Empty: the login service sends each client's registration certificate with the transaction. The verifier does not start without this variable |
| `VERIFIER_MAXAGE` | Time-out of a transaction without an accepted wallet response, see Timeouts above. Example `PT5M` |
| `VERIFIER_PRESENTATIONS_CLEANUP_MAXAGE` | How long the verifier keeps a transaction, its wallet response and its event log, which contain the presented PID, in memory. Example `PT10M` |
| `VERIFIER_ATTESTATIONCLASSIFICATIONS_PID_DOCTYPES` | `eu.europa.ec.eudi.pid.1`. The verifier rejects every credential whose type is not classified; for an mdoc it then answers with an internal error instead of a rejection. The classification also tells the verifier to ask the trust validator about the document's issuer as a PID issuer |
| `VERIFIER_TRUSTVALIDATOR_SERVICEURL` | URL of the trust validator's `/trust` endpoint, see PID issuer trust above. Without it the verifier accepts a PID of any issuer. Example `http://eudi-trust-validator:8080/trust` |
| `VERIFIER_VALIDATION_STATUSCHECK_ENABLED` | `true` (the default): the verifier fetches the token status list named in the credential and rejects the presentation when the list is unreachable, so the verifier needs outbound access to the PID issuer's status list host |
| `JAVA_TOOL_OPTIONS` | e.g. `-XX:MaxDirectMemorySize=256M`; the container image limits direct memory to 10 MB, which runs out after a few transactions on hosts with many CPUs |

The verifier keeps transactions in memory only (a restart fails logins in progress with `EUDI_INTERNAL_ERROR`) and must run as a single instance. Its backend API is not authenticated and listens on the same port as its wallet routes: only `GET /wallet/request.jwt/*` and `POST /wallet/direct_post/*` may be reachable from the internet (and only for the same-device flow), while `/ui/**`, `/utilities/**`, `/actuator/**`, `/swagger-ui`, `/public/**`, `/webjars/**`, `/` and every other `/wallet/` path must be reachable only by the login service and operators. Anyone who can reach `/ui/**` can read a wallet response by its transaction id. The verifier logs presented credentials, nonces and response codes.

The trust validator decides which PID issuers TARA trusts, so it and its list of PID providers need the same protection: its API is not authenticated and must be reachable only by the verifier, and it does not verify the signature of a List of Trusted Entities, so the list must come from a location that only its publisher can change. It needs outbound access to the list and to the CRL hosts of the PID issuers. It is configured with `TRUST_VALIDATOR_TRUST_SOURCES_PID_PROVIDERS_LOTE_LOCATION` (the list's URL), `..._LOTE_ISSUANCE_SERVICE` (`http://uri.etsi.org/19602/SvcType/PID/Issuance`) and `..._LOTE_REVOCATION_SERVICE`, the mandatory cache directories `TRUST_VALIDATOR_LOTE_FILE_CACHE_LOCATION` and `TRUST_VALIDATOR_DSS_FILE_CACHE_LOCATION`, and `TRUST_VALIDATOR_ENABLE_CERTIFICATE_REVOCATION_CHECK` (default `true`).

<a name="legalperson_conf"></a>
## 1.8 Legal person attributes

Table 1.8.1 - Enabling legal-person attribute support 

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.legal-person-authentication.enabled` | No | Enables or disables the legalperson attribute support and endpoints. Defaults to `true` if not specified.  |


Table 1.8.2 - Integration with the Estonian business registry

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.legal-person-authentication.x-road-server-url` | Yes | X-Road security request URL. Example `https://localhost:9877/cgi-bin/consumer_proxy`  |
| `tara.legal-person-authentication.x-road-service-member-class` | Yes | X-Road service member class. Example `GOV`  |
| `tara.legal-person-authentication.x-road-service-instance` | Yes | X-Road service instance. Example `ee-dev`  |
| `tara.legal-person-authentication.x-road-service-member-code` | Yes | X-Road service member code. Example `70000310`  |
| `tara.legal-person-authentication.x-road-service-subsystem-code` | Yes | X-Road service subsystem code. Example `arireg`  |
| `tara.legal-person-authentication.x-road-client-subsystem-member-class` | Yes | X-Road client subsystem member class. Example `GOV`  |
| `tara.legal-person-authentication.x-road-client-subsystem-instance` | Yes | X-Road client subsystem instance. Example `ee-dev`  |
| `tara.legal-person-authentication.x-road-client-subsystem-member-code` | Yes | X-Road client subsystem member code. Example `70006317`  |
| `tara.legal-person-authentication.x-road-client-subsystem-code` | Yes | X-Road client subsystem code. Example `idp`  |
| `tara.legal-person-authentication.x-road-server-read-timeout-in-milliseconds` | No | X-Road security server response read timeout in milliseconds. Defaults to 3000 if not specified.  |
| `tara.legal-person-authentication.x-road-server-connect-timeout-in-milliseconds` | No | X-Road security server connect timeout in milliseconds. Defaults to 3000 if not specified.  |
| `tara.legal-person-authentication.esindus-v2-allowed-types` | No | List of legal person types in arireg.esindus_v2 service response that are considered valid for authentication. Defaults to `TÜ,UÜ, OÜ,AS,TÜH,SA,MTÜ` if not specified.  |

<a name="monitoring_conf"></a>
## 1.9 Monitoring

The webapp uses `Spring Boot Actuator` to enable endpoints for monitoring support. To customize Monitoring, Metrics, Auditing and more, see [Spring Boot Actuator documentation](https://docs.spring.io/spring-boot/docs/current/reference/html/production-ready-features.html#production-ready).
For configuring readiness and liveness probes, see [Kubernetes Probes](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html#actuator.endpoints.kubernetes-probes).

Table 1.9.1 - Health endpoint configuration

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.health-endpoint.expiration-warning-period-in-days` | No | Number of days before a truststore certificate's expiry at which the truststore health indicator starts reporting a warning. Default `30` |

<a name="session_and_sec_conf"></a>
## 1.10 Security and session management

<a name="ignite_conf"></a>
### 1.10.1 Ignite configuration

Ignite is used for storing user’s session information.

| Map name        |  Description |
| :---------------- | :---------- |
| `spring:session:sessions` | Session cache. Holds users' session information. Default configuration: cacheMode:PARTITIONED, atomicityMode:ATOMIC, backups:0, expiry: 300s |

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `spring.session.timeout` | No | Session timeout. If a duration suffix is not specified, seconds will be used. Default value `300s` |
| `ignite.ignite-instance-name` | No | Ignite instance name. Default value `tara-ignite` |
| `ignite.discovery-spi.ip-finder.addresses` | Yes | Ignite cluster node discovery addresses. Should minimally contain local node ip address. Example value `['192.168.1.1','192.168.1.2']` |
| `ignite.ssl-context-factory.key-store-type` | Yes | Ignite key store type. Example value `PKCS12` |
| `ignite.ssl-context-factory.key-store-file-path` | Yes | Ignite key store path. Example value `/test/resources/tls-keystore.p12` |
| `ignite.ssl-context-factory.key-store-password` | Yes | Ignite key store password. |
| `ignite.ssl-context-factory.trust-store-type` | Yes | Ignite trust store type. Example value `PKCS12` |
| `ignite.ssl-context-factory.trust-store-file-path` | Yes | Ignite trust store path. Example value `/test/resources/tls-truststore.p12` |
| `ignite.ssl-context-factory.trust-store-password` | Yes | Ignite trust store password. |
| `ignite.ssl-context-factory.protocol` | No | Default protocol* (see the list of supported [values](https://docs.oracle.com/en/java/javase/17/docs/specs/security/standard-names.html#sslcontext-algorithms)). Defaults to `TLS` if not specified |
| `ignite.ssl-context-factory.protocols` | No | List of enabled protocols* (see the list of [standard names for protocols](https://docs.oracle.com/en/java/javase/17/docs/specs/security/standard-names.html#additional-jsse-standard-names)). Defaults to JVM specific configuration if not specified |
| `ignite.ssl-context-factory.cipher-suites` | No | List of enabled cipher suites (see the list of [standard names for cipher suites](https://docs.oracle.com/en/java/javase/17/docs/specs/security/standard-names.html#jsse-cipher-suite-names)). Defaults to JVM specific configuration if not specified |

\* For Ignite 2.10.0 and older, [TLSv1.3 is not supported](https://ignite.apache.org/docs/2.10.0/quick-start/java#running-ignite-with-java-11).

Cache durability can be configured per cache, where `<cache>` is `session-cache`,
`eidas-relay-state-cache` or `alerts-cache`.

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.ignite.<cache>.cache-mode` | No | `PARTITIONED` splits entries between nodes, `REPLICATED` keeps a copy of every entry on every node. Default `PARTITIONED` |
| `tara.ignite.<cache>.backups` | No | Number of copies of each partition kept on other nodes. Ignored when cache mode is `REPLICATED`. Default `0` |
| `tara.ignite.<cache>.write-synchronization-mode` | No | `FULL_SYNC` returns from a write only after all backups have it, `PRIMARY_SYNC` returns earlier. Default `PRIMARY_SYNC` |
| `tara.ignite.<cache>.read-from-backup` | No | Whether a read may be served from a backup copy on the local node. With `PRIMARY_SYNC` backups are updated asynchronously, so `false` avoids reading stale data at the cost of a network hop to the primary node. Default `true` |

The defaults mean an entry exists on one node only, so losing that node loses the entry. Deployments
with more than one replica should set at least `tara.ignite.session-cache.backups` to `1`. Note that:

* a backup is a copy on another Ignite node, i.e. another pod, so the pods must run on separate hosts;
* Ignite fixes a cache's configuration when the cache is first created in the cluster, so all nodes
  have to be stopped and started for a change to apply;
* `backups: 1` roughly doubles the memory needed for the cache.

<a name="sec_conf"></a>
## 1.11 Security and Session management

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `spring.session.timeout` | No | Session timeout. If a duration suffix is not specified, seconds will be used. Default value `300s` |
| `tara.content-security-policy` | No | Content security policy. Default value `connect-src 'self'; default-src 'none'; font-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; block-all-mixed-content` |

<a name="logging_conf"></a>
## 1.12 Logging configuration
| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.masked_field_names` | No | Comma separated field names to mask when structurally logging objects. Default value `session_id` |

| Environment variable        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `LOG_HOME` | No | Log files path. Default value Java IO temp dir (java.io.tmpdir) or `/tmp` |
| `LOG_FILES_MAX_COUNT` | No | Rolling file appender max files history. Default value `31` |
| `LOG_FILE_LEVEL` | No | Log level for file logging. Default value `OFF` |
| `LOG_CONSOLE_PATTERN` | No | Log files path. Default value `%d{yyyy-MM-dd'T'HH:mm:ss.SSS'Z',GMT} [${springAppName}] [%15.15t] %highlight(%-5level) %-40.40logger{39} %green(%marker) [%X{trace.id},%X{transaction.id}] -%X{remoteHost} -%msg%n}` |
| `LOG_CONSOLE_LEVEL` | No | Log files path. Default value `INFO` |

Application logs:

````
${LOG_HOME}/TaraLoginService.%d{yyyy-MM-dd,GMT}.log
````

Authentication statistics logs:

````
${LOG_HOME}/TaraLoginServiceStatistics.%d{yyyy-MM-dd,GMT}.log
````

Statistic logs contain authentication end results with states AUTHENTICATION_SUCCESS, AUTHENTICATION_FAILED or AUTHENTICATION_CANCELED. 

<a name="alerts_conf"></a>
## 1.13 Alerts config

Table 1.13.1 - Alerts service configuration parameters 

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.alerts.enabled` | No | Enables alerts update service. Default value `false` |
| `tara.alerts.host-url` | Yes | Request url used when refreshing alerts list. Example value `http://alerts-mock:8080/alerts` |
| `tara.alerts.connection-timeout-milliseconds` | No | Connection timeout in milliseconds. Default value `3000`|
| `tara.alerts.read-timeout-milliseconds` | No | Read timeout in milliseconds. Default value `3000`|
| `tara.alerts.refresh-alerts-interval-in-milliseconds` | No | How often alerts are requested from the configured alerts url. Default. `600000` |
| `tara.alerts.alerts-cache-duration-in-seconds` | No | How long alerts request results are kept in cache, in case next refresh fails. Default. `86400` |
| `tara.alerts.smart-id-info-alert-enabled` | No | Show a built-in informational alert in the UI specifically for Smart-ID. Default `false` |

Table 1.13.2 - Static alert configuration parameters

| Parameter        | Mandatory | Description, example |
| :---------------- | :---------- | :----------------|
| `tara.alerts.static-alert.message-templates[x].message` | No | Static alert message.|
| `tara.alerts.static-alert.message-templates[x].locale` | No | Static alert message locale. Example value: `et` |

Where x denotes index. Example:

````
tara.alerts.static-alert.message-templates[0].message=Tegemist on testkeskkonnaga ja autentimiseks vajalik info on <a href="https://e-gov.github.io/TARA-Doku/Testimine#testimine-testnumbrite-ja-id-kaardiga">TARA dokumentatsioonis</a>!
tara.alerts.static-alert.message-templates[0].locale=en
tara.alerts.static-alert.message-templates[1].message=This is a test environment and necessary credentials for testing is available in <a href="https://e-gov.github.io/TARA-Doku/Testimine#testimine-testnumbrite-ja-id-kaardiga">TARA documentation</a>!
tara.alerts.static-alert.message-templates[1].locale=en
````

## APPENDIX

<a name="api_docs"></a>
### API specification

API description in OpenAPI format can be found [here](doc/api-specification.yml).
