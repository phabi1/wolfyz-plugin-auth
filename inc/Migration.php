<?php

namespace Wolf\Auth;

/**
 * Takes over from the former login plugin (daggerhart-openid-connect-generic):
 * its connection settings, the links between WordPress and club accounts,
 * and the refresh tokens, so that nobody has to sign in again. Then turns it
 * off: both plugins would answer wp-login.php.
 *
 * Runs on activation, and once after an update that changes VERSION.
 */
class Migration
{
    public const VERSION = '1';
    private const VERSION_OPTION = 'wolf_auth_migration';
    private const FORMER_PLUGIN = 'daggerhart-openid-connect-generic/openid-connect-generic.php';
    private const FORMER_SETTINGS = 'openid_connect_generic_settings';
    private const FORMER_SUBJECT = 'openid-connect-generic-subject-identity';
    private const FORMER_TOKENS = 'openid-connect-generic-last-token-response';

    public function register(): void
    {
        add_action('admin_init', [$this, 'runIfNeeded']);
    }

    public function runIfNeeded(): void
    {
        if (get_option(self::VERSION_OPTION) !== self::VERSION) {
            $this->run();
        }
    }

    public function run(): void
    {
        $this->importSettings();
        $this->importUsers();
        $this->deactivateFormerPlugin();
        update_option(self::VERSION_OPTION, self::VERSION);
    }

    private function importSettings(): void
    {
        $current = get_option(Settings::OPTION);
        $former = get_option(self::FORMER_SETTINGS);
        if (!empty($current) || !is_array($former)) {
            return;
        }

        $issuer = (string) ($former['issuer'] ?? '');
        if ($issuer === '') {
            $issuer = self::origin((string) ($former['endpoint_login'] ?? ''));
        }
        $serverUrl = self::origin((string) ($former['endpoint_token'] ?? ''));

        update_option(Settings::OPTION, [
            'issuer' => rtrim($issuer, '/'),
            'server_url' => $serverUrl !== rtrim($issuer, '/') ? $serverUrl : '',
            'client_id' => (string) ($former['client_id'] ?? ''),
            'client_secret' => (string) ($former['client_secret'] ?? ''),
            'scope' => (string) ($former['scope'] ?? ''),
        ], false);
    }

    private function importUsers(): void
    {
        global $wpdb;

        // The former plugin stored global user options: meta keys without
        // the table prefix (or with it, by older versions).
        $keys = [self::FORMER_SUBJECT, $wpdb->get_blog_prefix() . self::FORMER_SUBJECT];
        $placeholders = implode(',', array_fill(0, count($keys), '%s'));
        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key IN ($placeholders)",
            ...$keys,
        ));

        foreach ($rows as $row) {
            $userId = (int) $row->user_id;
            if ($row->meta_value === '' || get_user_meta($userId, UserLinker::SUBJECT_META, true) !== '') {
                continue;
            }
            update_user_meta($userId, UserLinker::SUBJECT_META, (string) $row->meta_value);

            $former = get_user_option(self::FORMER_TOKENS, $userId);
            if (!is_array($former)) {
                $former = get_user_meta($userId, self::FORMER_TOKENS, true);
            }
            if (is_array($former) && !empty($former['refresh_token'])) {
                // Expired on purpose: the first use refreshes it.
                update_user_meta($userId, Tokens::META, [
                    'access_token' => '',
                    'refresh_token' => (string) $former['refresh_token'],
                    'id_token' => (string) ($former['id_token'] ?? ''),
                    'expires_at' => 0,
                ]);
            }
        }
    }

    private function deactivateFormerPlugin(): void
    {
        if (!function_exists('is_plugin_active')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        if (is_plugin_active(self::FORMER_PLUGIN)) {
            deactivate_plugins(self::FORMER_PLUGIN, true);
        }
    }

    private static function origin(string $url): string
    {
        $parts = wp_parse_url($url);
        if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
            return '';
        }

        return $parts['scheme'] . '://' . $parts['host'] . (isset($parts['port']) ? ':' . $parts['port'] : '');
    }
}
