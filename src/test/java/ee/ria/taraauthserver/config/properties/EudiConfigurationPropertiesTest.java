package ee.ria.taraauthserver.config.properties;

import ee.ria.taraauthserver.config.properties.AuthConfigurationProperties.EudiConfigurationProperties;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EudiConfigurationPropertiesTest {
    @Test
    void defaults() {
        EudiConfigurationProperties properties = new EudiConfigurationProperties();

        assertEquals("openid4vp", properties.getAuthorizationRequestScheme());
        assertEquals(180, properties.getPresentationTimeoutInSeconds());
        assertTrue(properties.getWeb2app().isEnabled());
        assertTrue(properties.getDcApi().isEnabled());
        assertEquals(5000, properties.getConnectionTimeoutMilliseconds());
        assertEquals(10000, properties.getReadTimeoutMilliseconds());
        assertEquals(50, properties.getMaxConnectionsTotal());
    }

    @Test
    void toString_leavesOutTruststorePassword() {
        EudiConfigurationProperties properties = validProperties();

        String description = properties.toString();

        assertTrue(description.contains("http://eudi-verifier:8080"));
        assertFalse(description.contains("truststore-password-value"));
    }

    @Test
    void validateConfiguration_levelOfAssuranceMissing_throws() {
        EudiConfigurationProperties properties = validProperties();
        properties.setLevelOfAssurance(null);

        IllegalArgumentException exception = assertThrows(IllegalArgumentException.class, properties::validateConfiguration);

        assertEquals("EUDI wallet level of assurance must be configured", exception.getMessage());
    }

    @Test
    void validateConfiguration_bothFlowsDisabled_throws() {
        EudiConfigurationProperties properties = validProperties();
        properties.getWeb2app().setEnabled(false);
        properties.getDcApi().setEnabled(false);

        IllegalArgumentException exception = assertThrows(IllegalArgumentException.class, properties::validateConfiguration);

        assertEquals("If EUDI wallet is enabled, then at least one of the EUDI wallet authentication flows must be "
                + "enabled: 'web2app' or 'dc-api'", exception.getMessage());
    }

    @Test
    void validateConfiguration_validProperties_passes() {
        assertDoesNotThrow(validProperties()::validateConfiguration);
    }

    @Test
    void validation_validProperties_noViolations() {
        assertEquals(Set.of(), violatedProperties(validProperties()));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1})
    void validation_nonPositiveNumericSettings_rejected(int value) {
        EudiConfigurationProperties properties = validProperties();
        properties.setPresentationTimeoutInSeconds(value);
        properties.setConnectionTimeoutMilliseconds(value);
        properties.setReadTimeoutMilliseconds(value);
        properties.setMaxConnectionsTotal(value);

        assertEquals(Set.of("presentationTimeoutInSeconds", "connectionTimeoutMilliseconds", "readTimeoutMilliseconds",
                "maxConnectionsTotal"), violatedProperties(properties));
    }

    @Test
    void validation_missingMandatorySettings_rejected() {
        EudiConfigurationProperties properties = validProperties();
        properties.setVerifierUrl(" ");

        assertEquals(Set.of("verifierUrl"), violatedProperties(properties));
    }

    @ParameterizedTest
    @ValueSource(strings = {"openid4vp://", "1openid4vp", "open id", ""})
    void validation_invalidAuthorizationRequestScheme_rejected(String scheme) {
        EudiConfigurationProperties properties = validProperties();
        properties.setAuthorizationRequestScheme(scheme);

        assertEquals(Set.of("authorizationRequestScheme"), violatedProperties(properties));
    }

    @ParameterizedTest
    @ValueSource(strings = {"openid4vp", "haip-vp", "eudi-openid4vp", "x.y+z"})
    void validation_validAuthorizationRequestScheme_accepted(String scheme) {
        EudiConfigurationProperties properties = validProperties();
        properties.setAuthorizationRequestScheme(scheme);

        assertEquals(Set.of(), violatedProperties(properties));
    }

    private static EudiConfigurationProperties validProperties() {
        EudiConfigurationProperties properties = new EudiConfigurationProperties();
        properties.setLevelOfAssurance(LevelOfAssurance.HIGH);
        properties.setVerifierUrl("http://eudi-verifier:8080");
        return properties;
    }

    private static Set<String> violatedProperties(EudiConfigurationProperties properties) {
        try (var validatorFactory = Validation.buildDefaultValidatorFactory()) {
            Validator validator = validatorFactory.getValidator();
            return validator.validate(properties).stream()
                    .map(ConstraintViolation::getPropertyPath)
                    .map(Object::toString)
                    .map(path -> path.replaceAll("\\[.*", ""))
                    .collect(Collectors.toSet());
        }
    }
}
