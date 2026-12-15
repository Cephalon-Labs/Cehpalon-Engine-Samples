package cehpalon.fixture;

import java.util.List;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.AccessToken;

/** Issuer policy for the selected API client. Applied to access tokens before signing. */
public final class AccessNotBefore extends AbstractOIDCProtocolMapper implements OIDCAccessTokenMapper {
    @Override public String getId() { return "cehpalon-access-not-before"; }
    @Override public String getDisplayCategory() { return "Token mapper"; }
    @Override public String getDisplayType() { return "Access token validity start"; }
    @Override public String getHelpText() { return "Start validity no earlier than issuance. Keep any later bound."; }
    @Override public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }

    @Override
    public AccessToken transformAccessToken(AccessToken token, ProtocolMapperModel mapping,
            KeycloakSession session, UserSessionModel user, ClientSessionContext client) {
        Long issued = token.getIat();
        if (issued == null || token.getExp() == null) {
            throw new IllegalStateException("A bounded access token is required.");
        }
        long start = token.getNbf() == null ? issued : Math.max(issued, token.getNbf());
        if (start >= token.getExp()) {
            throw new IllegalStateException("Empty access token validity window.");
        }
        token.nbf(start);
        return token;
    }
}
