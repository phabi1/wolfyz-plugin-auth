<?php

namespace Wolf\Auth;

/**
 * Connection to the auth server. Each value comes from a wp-config.php
 * constant when defined, otherwise from the "wolf_auth_settings" option
 * (Settings > Wolf Auth).
 *
 * - issuer: public URL of the auth server, opened by the browser and checked
 *   against the "iss" claim (https://auth.rollerlesloups.fr).
 * - server_url: URL WordPress itself calls (token, JWKS); defaults to the
 *   issuer. Locally the containers reach the auth server at http://auth.
 */
class Settings
{
    public const OPTION = 'wolf_auth_settings';
    public const DEFAULT_SCOPE = 'openid profile email api';

    private const CONSTANTS = [
        'issuer' => 'WOLF_AUTH_ISSUER',
        'server_url' => 'WOLF_AUTH_SERVER_URL',
        'client_id' => 'WOLF_AUTH_CLIENT_ID',
        'client_secret' => 'WOLF_AUTH_CLIENT_SECRET',
    ];

    public static function get(string $key): string
    {
        $constant = self::CONSTANTS[$key] ?? null;
        if ($constant !== null && defined($constant)) {
            return (string) constant($constant);
        }
        $settings = get_option(self::OPTION, []);

        return is_array($settings) ? (string) ($settings[$key] ?? '') : '';
    }

    /** Whether a wp-config.php constant sets the value (not editable in the admin). */
    public static function isConstant(string $key): bool
    {
        $constant = self::CONSTANTS[$key] ?? null;

        return $constant !== null && defined($constant);
    }

    public static function issuer(): string
    {
        return rtrim(self::get('issuer'), '/');
    }

    public static function serverUrl(): string
    {
        $url = rtrim(self::get('server_url'), '/');

        return $url !== '' ? $url : self::issuer();
    }

    public static function clientId(): string
    {
        return self::get('client_id');
    }

    public static function clientSecret(): string
    {
        return self::get('client_secret');
    }

    public static function scope(): string
    {
        $scope = trim(self::get('scope'));

        return $scope !== '' ? $scope : self::DEFAULT_SCOPE;
    }

    public static function isConfigured(): bool
    {
        return self::issuer() !== '' && self::clientId() !== '' && self::clientSecret() !== '';
    }

    /** Redirect URI of the login, to register on the auth client. */
    public static function callbackUrl(): string
    {
        return site_url('wp-login.php?action=' . Login::CALLBACK_ACTION, 'login');
    }

    /** Where the auth server sends the browser back after signing out; also a registered redirect URI. */
    public static function postLogoutUrl(): string
    {
        return home_url('/');
    }
}
