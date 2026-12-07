<?php

namespace Wolf\Auth;

/**
 * Sign-in and sign-out through the auth server.
 *
 * - wp-login.php sends the browser to the auth server (authorization code
 *   flow with PKCE). wp-login.php?local=1 keeps the WordPress form, for the
 *   administrators when the auth server is down.
 * - The auth server sends it back to wp-login.php?action=wolf-auth, which
 *   signs the user in and goes back to the page they came from.
 * - Signing out of WordPress also signs out of the auth server.
 */
class Login
{
    public const CALLBACK_ACTION = 'wolf-auth';
    private const STATE_COOKIE = 'wolf_auth_state';
    private const STATE_TRANSIENT = 'wolf_auth_state_';
    /** Time allowed to sign in on the auth server, in seconds. */
    private const STATE_TTL = 15 * MINUTE_IN_SECONDS;

    private ?string $logoutIdToken = null;

    public function __construct(
        private readonly OidcClient $client = new OidcClient(),
        private readonly Tokens $tokens = new Tokens(),
        private readonly UserLinker $linker = new UserLinker(),
    ) {
    }

    public function register(): void
    {
        add_action('login_init', [$this, 'route']);
        add_filter('wp_login_errors', [$this, 'showError']);
        add_action('wp_logout', [$this, 'onLogout']);
        add_filter('logout_redirect', [$this, 'logoutRedirect'], 99);
        add_filter('allowed_redirect_hosts', [$this, 'allowAuthHost']);
    }

    public function route(): void
    {
        $action = isset($_REQUEST['action']) ? sanitize_key(wp_unslash($_REQUEST['action'])) : 'login';
        if ($action === self::CALLBACK_ACTION) {
            $this->callback();
        }
        if ($action !== 'login' || ($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET' || !Settings::isConfigured()) {
            return;
        }
        // WordPress form: asked for, after a failed sign-in, or in the
        // pop-up that renews an expired session in the admin.
        if (isset($_GET['local']) || isset($_GET['wolf-auth-error']) || isset($_GET['interim-login'])) {
            return;
        }
        if (isset($_GET['loggedout'])) {
            $this->redirect(home_url('/'));
        }

        $redirectTo = isset($_GET['redirect_to']) ? wp_unslash((string) $_GET['redirect_to']) : '';
        if (is_user_logged_in() && empty($_GET['reauth'])) {
            $this->redirect(wp_validate_redirect($redirectTo, home_url('/')));
        }

        $this->start($redirectTo);
    }

    /**
     * @param \WP_Error $errors
     */
    public function showError($errors): \WP_Error
    {
        if (!$errors instanceof \WP_Error) {
            $errors = new \WP_Error();
        }
        if (isset($_GET['wolf-auth-error'])) {
            $code = sanitize_key(wp_unslash($_GET['wolf-auth-error']));
            $errors->add('wolf_auth', sprintf(
                '%s <a href="%s">%s</a>',
                esc_html($this->errorMessage($code)),
                esc_url(wp_login_url()),
                esc_html__('Réessayer', 'wolf-auth'),
            ));
        }

        return $errors;
    }

    public function onLogout(int $userId = 0): void
    {
        if ($userId <= 0) {
            return;
        }
        $this->logoutIdToken = $this->tokens->idToken($userId);
        $this->tokens->forget($userId);
    }

    /**
     * Every sign-out also ends the session on the auth server, even for an
     * account not linked (yet) to a club account: else the next visit to
     * wp-login.php signs the browser straight back in.
     */
    public function logoutRedirect(string $redirectTo): string
    {
        if (!Settings::isConfigured()) {
            return $redirectTo;
        }

        return $this->client->endSessionUrl($this->logoutIdToken);
    }

    /**
     * @param string[] $hosts
     * @return string[]
     */
    public function allowAuthHost(array $hosts): array
    {
        $host = wp_parse_url(Settings::issuer(), PHP_URL_HOST);
        if (is_string($host) && $host !== '') {
            $hosts[] = $host;
        }

        return $hosts;
    }

    private function start(string $redirectTo): never
    {
        $state = bin2hex(random_bytes(16));
        $nonce = bin2hex(random_bytes(16));
        $verifier = self::base64url(random_bytes(32));

        set_transient(self::STATE_TRANSIENT . $state, [
            'nonce' => $nonce,
            'verifier' => $verifier,
            'redirect_to' => $redirectTo,
        ], self::STATE_TTL);
        // Ties the state to this browser: a callback URL started by someone
        // else cannot sign this browser in to their account.
        $this->setStateCookie($state, time() + self::STATE_TTL);

        $challenge = self::base64url(hash('sha256', $verifier, true));
        $this->redirect($this->client->authorizeUrl($state, $nonce, $challenge), false);
    }

    private function callback(): never
    {
        try {
            $state = isset($_GET['state']) ? sanitize_text_field(wp_unslash($_GET['state'])) : '';
            $cookie = isset($_COOKIE[self::STATE_COOKIE]) ? sanitize_text_field(wp_unslash($_COOKIE[self::STATE_COOKIE])) : '';
            if ($state === '' || !hash_equals($cookie, $state)) {
                throw new AuthException('invalid-state', 'State missing or not started by this browser.');
            }
            $pending = get_transient(self::STATE_TRANSIENT . $state);
            delete_transient(self::STATE_TRANSIENT . $state);
            $this->setStateCookie('', time() - YEAR_IN_SECONDS);
            if (!is_array($pending)) {
                throw new AuthException('expired-state', 'Sign-in started too long ago.');
            }

            if (isset($_GET['error'])) {
                throw new AuthException(
                    'auth-' . sanitize_key(wp_unslash($_GET['error'])),
                    isset($_GET['error_description']) ? sanitize_text_field(wp_unslash($_GET['error_description'])) : '',
                );
            }
            $code = isset($_GET['code']) ? sanitize_text_field(wp_unslash($_GET['code'])) : '';
            if ($code === '') {
                throw new AuthException('no-code', 'No authorization code.');
            }

            $response = $this->client->exchangeCode($code, $pending['verifier']);
            if (empty($response['id_token'])) {
                throw new AuthException('no-id-token', 'No ID token (scope "openid" missing?).');
            }
            $claims = $this->client->validateIdToken((string) $response['id_token'], $pending['nonce']);
            $user = $this->linker->userFor($claims);
            $this->tokens->save($user->ID, $response);
        } catch (AuthException $e) {
            Log::error('login-failed', $e);
            $this->redirect(add_query_arg('wolf-auth-error', $e->errorCode, wp_login_url()));
        }

        wp_set_current_user($user->ID);
        wp_set_auth_cookie($user->ID, true, is_ssl());
        do_action('wp_login', $user->user_login, $user);

        $this->redirect(wp_validate_redirect((string) $pending['redirect_to'], home_url('/')));
    }

    private function errorMessage(string $code): string
    {
        return match ($code) {
            'email-not-verified' => __('Un compte du site existe déjà avec cette adresse email, mais elle n’est pas encore vérifiée sur votre compte du club. Vérifiez-la depuis votre profil du club, puis reconnectez-vous.', 'wolf-auth'),
            'linked-to-other-account' => __('Ce compte du site est déjà lié à un autre compte du club. Contactez un administrateur.', 'wolf-auth'),
            'invalid-state', 'expired-state' => __('La connexion a expiré. Veuillez réessayer.', 'wolf-auth'),
            'auth-access_denied' => __('La connexion a été annulée.', 'wolf-auth'),
            default => sprintf(
                /* translators: %s: error code */
                __('La connexion avec le compte du club a échoué (%s). Réessayez ou contactez un administrateur.', 'wolf-auth'),
                $code,
            ),
        };
    }

    private function setStateCookie(string $value, int $expires): void
    {
        setcookie(self::STATE_COOKIE, $value, [
            'expires' => $expires,
            'path' => SITECOOKIEPATH,
            'domain' => COOKIE_DOMAIN ?: '',
            'secure' => is_ssl(),
            'httponly' => true,
            // Lax: sent back when the auth server redirects to the site.
            'samesite' => 'Lax',
        ]);
    }

    private function redirect(string $url, bool $safe = true): never
    {
        $safe ? wp_safe_redirect($url) : wp_redirect($url);
        exit;
    }

    private static function base64url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
