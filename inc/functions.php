<?php

/**
 * Public API of wolf-auth for the other plugins (wolf-api).
 */

use Wolf\Auth\Settings;
use Wolf\Auth\Tokens;
use Wolf\Auth\UserLinker;

if (!function_exists('wolf_auth_access_token')) {
    /**
     * Access token of a user for the club API (the signed-in user by
     * default), refreshed if needed; null when they must sign in again.
     */
    function wolf_auth_access_token(?int $userId = null): ?string
    {
        $userId ??= get_current_user_id();

        return $userId > 0 ? (new Tokens())->accessToken($userId) : null;
    }
}

if (!function_exists('wolf_auth_subject')) {
    /**
     * Id ("sub") of the club account linked to a user (the signed-in user by
     * default), or null.
     */
    function wolf_auth_subject(?int $userId = null): ?string
    {
        $userId ??= get_current_user_id();

        return $userId > 0 ? (new UserLinker())->subjectOf($userId) : null;
    }
}

if (!function_exists('wolf_auth_client_credentials')) {
    /**
     * Client id and secret of the site on the auth server.
     *
     * @return array{client_id: string, client_secret: string}
     */
    function wolf_auth_client_credentials(): array
    {
        return ['client_id' => Settings::clientId(), 'client_secret' => Settings::clientSecret()];
    }
}
