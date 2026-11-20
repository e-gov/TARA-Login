package ee.ria.taraauthserver.authentication.eudi;

import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.ClaimsQuery;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.CredentialQuery;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.DcqlQuery;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.WalletResponse;
import ee.ria.taraauthserver.error.exceptions.EudiPresentationFailedException;
import tools.jackson.databind.JsonNode;

import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import static ee.ria.taraauthserver.error.ErrorCode.EUDI_PRESENTATION_REJECTED;

/**
 * The PID claims of a wallet response. All of them are mandatory.
 * <p>
 * The verifier checks that the wallet answered with the requested credential id, but neither the number of
 * presentations and their documents, nor the type of the presented credential, nor which data elements it discloses,
 * so these are checked here. The presentation itself is verified by the verifier only; {@link EudiPidCredential} just
 * decodes it.
 */
record EudiPidClaims(String personalAdministrativeNumber,
                     String issuingCountry,
                     String givenName,
                     String familyName,
                     LocalDate birthDate) {

    static final String CREDENTIAL_FORMAT_MSO_MDOC = "mso_mdoc";
    /**
     * Id of the PID in the DCQL query and the key of its presentations in {@code vp_token}.
     */
    static final String CREDENTIAL_ID = "pid";
    /**
     * Document type of the PID in ISO/IEC 18013-5 mdoc format.
     */
    static final String DOC_TYPE = "eu.europa.ec.eudi.pid.1";
    /**
     * Namespace of the PID data elements.
     */
    static final String NAMESPACE = "eu.europa.ec.eudi.pid.1";
    static final String CLAIM_FAMILY_NAME = "family_name";
    static final String CLAIM_GIVEN_NAME = "given_name";
    static final String CLAIM_BIRTH_DATE = "birth_date";
    static final String CLAIM_PERSONAL_ADMINISTRATIVE_NUMBER = "personal_administrative_number";
    static final String CLAIM_ISSUING_COUNTRY = "issuing_country";
    /**
     * ISO 3166-1 alpha-2 code. Being of fixed length, it keeps the subject (country followed by the personal
     * administrative number) unambiguous.
     */
    private static final Pattern ISSUING_COUNTRY_PATTERN = Pattern.compile("^[A-Z]{2}$");
    /**
     * The claims requested from the wallet, in the order of the DCQL query.
     */
    static final List<String> REQUESTED_CLAIMS = List.of(
            CLAIM_FAMILY_NAME,
            CLAIM_GIVEN_NAME,
            CLAIM_BIRTH_DATE,
            CLAIM_PERSONAL_ADMINISTRATIVE_NUMBER,
            CLAIM_ISSUING_COUNTRY);

    /**
     * One PID in ISO/IEC 18013-5 mdoc format with the data elements TARA needs. The verifier passes the query to the
     * wallet, but does not check the wallet response against it, see {@link #from(WalletResponse)}.
     */
    static DcqlQuery createPidQuery() {
        List<ClaimsQuery> claims = REQUESTED_CLAIMS.stream()
                .map(claim -> new ClaimsQuery(List.of(NAMESPACE, claim)))
                .toList();
        return new DcqlQuery(List.of(new CredentialQuery(CREDENTIAL_ID, CREDENTIAL_FORMAT_MSO_MDOC,
                Map.of("doctype_value", DOC_TYPE), claims)));
    }

    /**
     * @param walletResponse a wallet response without {@code error}
     */
    static EudiPidClaims from(WalletResponse walletResponse) {
        List<EudiPidCredential> documents = EudiPidCredential.parse(getPresentation(walletResponse.vpToken()));
        if (documents.size() != 1) {
            throw rejected("Presented DeviceResponse carries %d documents instead of one".formatted(documents.size()));
        }
        EudiPidCredential pid = documents.get(0);
        if (!DOC_TYPE.equals(pid.getDocType())) {
            throw rejected("Presented credential is not a PID, its docType is \"" + pid.getDocType() + "\"");
        }
        return new EudiPidClaims(
                requireClaim(pid, CLAIM_PERSONAL_ADMINISTRATIVE_NUMBER),
                requireIssuingCountry(pid),
                requireClaim(pid, CLAIM_GIVEN_NAME),
                requireClaim(pid, CLAIM_FAMILY_NAME),
                parseBirthDate(requireClaim(pid, CLAIM_BIRTH_DATE)));
    }

    /**
     * Exactly one presentation of the requested credential, as a base64url-encoded DeviceResponse.
     */
    private static String getPresentation(JsonNode vpToken) {
        if (vpToken == null || !vpToken.isObject() || vpToken.size() != 1 || !vpToken.has(CREDENTIAL_ID)) {
            throw rejected("Wallet response vp_token does not carry exactly the credential \"" + CREDENTIAL_ID + "\"");
        }
        JsonNode presentations = vpToken.get(CREDENTIAL_ID);
        if (!presentations.isArray() || presentations.size() != 1) {
            throw rejected("Wallet response vp_token carries %s presentations of credential \"%s\" instead of one"
                    .formatted(presentations.isArray() ? presentations.size() : "no", CREDENTIAL_ID));
        }
        JsonNode presentation = presentations.get(0);
        if (!presentation.isString()) {
            throw rejected("Wallet response vp_token carries a presentation that is not a string");
        }
        return presentation.stringValue();
    }

    /**
     * All requested PID data elements are text strings, {@code birth_date} a tagged one ({@code full-date}). The
     * verifier reads none of their values.
     */
    private static String requireClaim(EudiPidCredential pid, String name) {
        String value = pid.findElement(NAMESPACE, name)
                .orElseThrow(() -> missingClaim(name))
                .text();
        if (value == null) {
            throw rejected("Presented PID claim \"%s\" is not a string".formatted(name));
        }
        if (value.isBlank()) {
            throw missingClaim(name);
        }
        return value;
    }

    private static String requireIssuingCountry(EudiPidCredential pid) {
        String issuingCountry = requireClaim(pid, CLAIM_ISSUING_COUNTRY);
        if (!ISSUING_COUNTRY_PATTERN.matcher(issuingCountry).matches()) {
            throw rejected("Presented PID claim \"%s\" is not an ISO 3166-1 alpha-2 country code"
                    .formatted(CLAIM_ISSUING_COUNTRY));
        }
        return issuingCountry;
    }

    private static LocalDate parseBirthDate(String birthDate) {
        try {
            return LocalDate.parse(birthDate);
        } catch (DateTimeParseException e) {
            throw rejected("Presented PID claim \"%s\" is not an ISO date".formatted(CLAIM_BIRTH_DATE));
        }
    }

    private static EudiPresentationFailedException missingClaim(String name) {
        return rejected("Presented PID is missing mandatory claim \"%s\"".formatted(name));
    }

    private static EudiPresentationFailedException rejected(String message) {
        return new EudiPresentationFailedException(EUDI_PRESENTATION_REJECTED, message);
    }

}
