<?php

namespace Wolf\Auth;

/**
 * Tokens of a WordPress user on the auth server, kept in the user meta
 * "wolf_auth_tokens". The access token is refreshed when it is asked for and
 * about to expire, not on every page.
 */
class Tokens
{
    public const META = 'wolf_auth_tokens';
    /** Refresh this many seconds before the access token expires. */
    private const MARGIN = 60;
    /** How long a refresh may hold the lock, in seconds. */
    private const LOCK_TTL = 15;

    public function __construct(private readonly OidcClient $client = new OidcClient())
    {
    }

    /**
     * @param array<string, mixed> $response token response of the auth server
     */
    public function save(int $userId, array $response): void
    {
        $current = $this->read($userId);
        update_user_meta($userId, self::META, [
            'access_token' => (string) $response['access_token'],
            // The auth server may keep the refresh token: then it sends none.
            'refresh_token' => (string) ($response['refresh_token'] ?? $current['refresh_token'] ?? ''),
            'id_token' => (string) ($response['id_token'] ?? $current['id_token'] ?? ''),
            'expires_at' => time() + (int) ($response['expires_in'] ?? 0),
        ]);
    }

    public function forget(int $userId): void
    {
        delete_user_meta($userId, self::META);
    }

    public function idToken(int $userId): ?string
    {
        $idToken = $this->read($userId)['id_token'] ?? '';

        return $idToken !== '' ? $idToken : null;
    }

    /**
     * A valid access token of the user, refreshed if needed, or null when the
     * user must sign in again.
     */
    public function accessToken(int $userId): ?string
    {
        $tokens = $this->read($userId);
        if ($this->isFresh($tokens)) {
            return $tokens['access_token'];
        }
        if (empty($tokens['refresh_token'])) {
            return null;
        }

        // The auth server replaces the refresh token on every use: two pages
        // loading at once must not both spend the same one.
        if (!$this->lock($userId)) {
            return $this->waitForOtherRefresh($userId);
        }
        try {
            $this->save($userId, $this->client->refresh($tokens['refresh_token']));
        } catch (AuthException $e) {
            Log::error('refresh-failed', $e, $userId);
            // Revoked or expired: the user has to sign in again.
            if (str_starts_with($e->errorCode, 'token-invalid_')) {
                $this->forget($userId);
            }
            return null;
        } finally {
            $this->unlock($userId);
        }

        return $this->read($userId)['access_token'] ?? null;
    }

    /**
     * @return array{access_token?: string, refresh_token?: string, id_token?: string, expires_at?: int}
     */
    private function read(int $userId): array
    {
        wp_cache_delete($userId, 'user_meta');
        $tokens = get_user_meta($userId, self::META, true);

        return is_array($tokens) ? $tokens : [];
    }

    /**
     * @param array<string, mixed> $tokens
     */
    private function isFresh(array $tokens): bool
    {
        return !empty($tokens['access_token'])
            && (int) ($tokens['expires_at'] ?? 0) - self::MARGIN > time();
    }

    private function waitForOtherRefresh(int $userId): ?string
    {
        for ($i = 0; $i < 20; $i++) {
            usleep(250000);
            $tokens = $this->read($userId);
            if ($this->isFresh($tokens)) {
                return $tokens['access_token'];
            }
        }

        return null;
    }

    private function lock(int $userId): bool
    {
        $option = 'wolf_auth_refresh_lock_' . $userId;
        if (add_option($option, time(), '', false)) {
            return true;
        }
        // A lock left by a request that died.
        if ((int) get_option($option) < time() - self::LOCK_TTL) {
            delete_option($option);

            return add_option($option, time(), '', false);
        }

        return false;
    }

    private function unlock(int $userId): void
    {
        delete_option('wolf_auth_refresh_lock_' . $userId);
    }
}
