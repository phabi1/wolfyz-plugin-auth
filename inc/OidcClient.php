<?php

namespace Wolf\Auth;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;

/**
 * Calls to the auth server: authorization URL (code flow with PKCE), token
 * endpoint and ID token validation.
 */
class OidcClient
{
    private const JWKS_TRANSIENT = 'wolf_auth_jwks';
    private const JWKS_TTL = HOUR_IN_SECONDS;
    /** Clock skew tolerated between WordPress and the auth server, in seconds. */
    private const LEEWAY = 60;

    public function authorizeUrl(string $state, string $nonce, string $codeChallenge): string
    {
        return Settings::issuer() . '/oidc/authorize?' . http_build_query([
            'response_type' => 'code',
            'client_id' => Settings::clientId(),
            'redirect_uri' => Settings::callbackUrl(),
            'scope' => Settings::scope(),
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => $codeChallenge,
            'code_challenge_method' => 'S256',
        ], '', '&', PHP_QUERY_RFC3986);
    }

    public function endSessionUrl(?string $idToken): string
    {
        $params = [
            'client_id' => Settings::clientId(),
            'post_logout_redirect_uri' => Settings::postLogoutUrl(),
        ];
        if ($idToken) {
            $params['id_token_hint'] = $idToken;
        }

        return Settings::issuer() . '/signout?' . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * @return array<string, mixed> token response (access_token, refresh_token, id_token, expires_in)
     */
    public function exchangeCode(string $code, string $codeVerifier): array
    {
        return $this->tokenRequest([
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => Settings::callbackUrl(),
            'code_verifier' => $codeVerifier,
        ]);
    }

    /**
     * @return array<string, mixed> token response
     */
    public function refresh(string $refreshToken): array
    {
        return $this->tokenRequest([
            'grant_type' => 'refresh_token',
            'refresh_token' => $refreshToken,
        ]);
    }

    /**
     * Checks the signature, issuer, audience, dates and nonce of an ID token.
     *
     * @return array<string, mixed> its claims
     */
    public function validateIdToken(string $idToken, string $nonce): array
    {
        $claims = $this->decode($idToken);

        if (($claims['iss'] ?? null) !== Settings::issuer()) {
            throw new AuthException('invalid-id-token', 'Unexpected issuer.');
        }
        if (!in_array(Settings::clientId(), (array) ($claims['aud'] ?? []), true)) {
            throw new AuthException('invalid-id-token', 'The ID token was issued to another client.');
        }
        if (!isset($claims['nonce']) || !hash_equals($nonce, (string) $claims['nonce'])) {
            throw new AuthException('invalid-id-token', 'Nonce mismatch.');
        }
        if (empty($claims['sub']) || !is_string($claims['sub'])) {
            throw new AuthException('invalid-id-token', 'The ID token has no subject.');
        }

        return $claims;
    }

    /**
     * Checks the signature and the dates of the token. An unknown key id
     * fetches the keys again once: the auth server may have rotated them.
     *
     * @return array<string, mixed>
     */
    private function decode(string $idToken): array
    {
        JWT::$leeway = self::LEEWAY;
        foreach ([false, true] as $refreshKeys) {
            try {
                $payload = JWT::decode($idToken, JWK::parseKeySet($this->jwks($refreshKeys), 'RS256'));

                return json_decode((string) wp_json_encode($payload), true) ?: [];
            } catch (AuthException $e) {
                throw $e;
            } catch (\UnexpectedValueException $e) {
                if (!$refreshKeys && str_contains($e->getMessage(), '"kid"')) {
                    continue;
                }
                throw new AuthException('invalid-id-token', $e->getMessage());
            } catch (\Throwable $e) {
                throw new AuthException('invalid-id-token', $e->getMessage());
            }
        }

        throw new AuthException('invalid-id-token', 'Unknown signing key.');
    }

    /**
     * @return array<string, mixed>
     */
    private function jwks(bool $refresh): array
    {
        $jwks = $refresh ? false : get_transient(self::JWKS_TRANSIENT);
        if (is_array($jwks)) {
            return $jwks;
        }

        $response = wp_remote_get(Settings::serverUrl() . '/.well-known/jwks.json', ['timeout' => 10]);
        $jwks = is_wp_error($response) ? null : json_decode(wp_remote_retrieve_body($response), true);
        if (!is_array($jwks) || empty($jwks['keys'])) {
            throw new AuthException('jwks-unavailable', 'The keys of the auth server could not be read.');
        }
        set_transient(self::JWKS_TRANSIENT, $jwks, self::JWKS_TTL);

        return $jwks;
    }

    /**
     * @param array<string, string> $params
     * @return array<string, mixed>
     */
    private function tokenRequest(array $params): array
    {
        $response = wp_remote_post(Settings::serverUrl() . '/oidc/token', [
            'timeout' => 10,
            'headers' => ['Accept' => 'application/json'],
            'body' => $params + [
                'client_id' => Settings::clientId(),
                'client_secret' => Settings::clientSecret(),
            ],
        ]);
        if (is_wp_error($response)) {
            throw new AuthException('token-request-failed', $response->get_error_message());
        }

        $data = json_decode(wp_remote_retrieve_body($response), true);
        if (!is_array($data) || isset($data['error']) || empty($data['access_token'])) {
            $error = is_array($data) ? (string) ($data['error'] ?? 'invalid-response') : 'invalid-response';
            $description = is_array($data) ? (string) ($data['error_description'] ?? $data['message'] ?? '') : '';
            throw new AuthException('token-' . $error, $description ?: 'HTTP ' . wp_remote_retrieve_response_code($response));
        }

        return $data;
    }
}
