<?php

namespace Wolf\Auth\Admin;

use Wolf\Auth\Settings;

/**
 * Settings > Wolf Auth: connection to the auth server. Values set by a
 * wp-config.php constant are shown read-only.
 */
class SettingsPage
{
    private const PAGE = 'wolf-auth';
    private const GROUP = 'wolf_auth';

    public function register(): void
    {
        add_action('admin_menu', [$this, 'addPage']);
        add_action('admin_init', [$this, 'registerSetting']);
    }

    public function addPage(): void
    {
        add_options_page('Wolf Auth', 'Wolf Auth', 'manage_options', self::PAGE, [$this, 'render']);
    }

    public function registerSetting(): void
    {
        register_setting(self::GROUP, Settings::OPTION, [
            'type' => 'array',
            'sanitize_callback' => [$this, 'sanitize'],
            'default' => [],
        ]);
    }

    /**
     * @param mixed $input
     * @return array<string, string>
     */
    public function sanitize($input): array
    {
        $input = is_array($input) ? $input : [];
        $current = get_option(Settings::OPTION, []);
        $current = is_array($current) ? $current : [];

        $secret = trim((string) ($input['client_secret'] ?? ''));

        return [
            'issuer' => untrailingslashit(esc_url_raw(trim((string) ($input['issuer'] ?? '')))),
            'server_url' => untrailingslashit(esc_url_raw(trim((string) ($input['server_url'] ?? '')))),
            'client_id' => sanitize_text_field((string) ($input['client_id'] ?? '')),
            // Left empty: keep the current secret, never shown again.
            'client_secret' => $secret !== '' ? $secret : (string) ($current['client_secret'] ?? ''),
            'scope' => sanitize_text_field((string) ($input['scope'] ?? '')),
        ];
    }

    public function render(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        $fields = [
            'issuer' => ['Serveur d’authentification', 'URL publique, ouverte par le navigateur (ex. https://auth.rollerlesloups.fr).', 'url'],
            'server_url' => ['URL interne du serveur', 'Facultatif : URL appelée par WordPress lui-même, si elle diffère (ex. http://auth en local).', 'url'],
            'client_id' => ['Client ID', '', 'text'],
            'client_secret' => ['Client secret', 'Laisser vide pour garder le secret actuel.', 'password'],
            'scope' => ['Scopes', 'Par défaut : ' . Settings::DEFAULT_SCOPE, 'text'],
        ];
        ?>
        <div class="wrap">
            <h1>Wolf Auth</h1>
            <p>Connexion au site avec le compte du club. Adresses à enregistrer dans les <code>redirect_uris</code> du client sur le serveur d’authentification :</p>
            <ul>
                <li><code><?php echo esc_html(Settings::callbackUrl()); ?></code> (retour de connexion)</li>
                <li><code><?php echo esc_html(Settings::postLogoutUrl()); ?></code> (retour de déconnexion)</li>
            </ul>
            <p>Formulaire WordPress de secours : <a href="<?php echo esc_url(add_query_arg('local', '1', wp_login_url())); ?>"><code>wp-login.php?local=1</code></a></p>
            <form method="post" action="options.php">
                <?php settings_fields(self::GROUP); ?>
                <table class="form-table" role="presentation">
                    <?php foreach ($fields as $key => [$label, $help, $type]) :
                        $constant = Settings::isConstant($key);
                        $value = $key === 'client_secret' ? '' : Settings::get($key);
                        ?>
                        <tr>
                            <th scope="row"><label for="wolf-auth-<?php echo esc_attr($key); ?>"><?php echo esc_html($label); ?></label></th>
                            <td>
                                <input class="regular-text" type="<?php echo esc_attr($type); ?>"
                                    id="wolf-auth-<?php echo esc_attr($key); ?>"
                                    name="<?php echo esc_attr(Settings::OPTION . '[' . $key . ']'); ?>"
                                    value="<?php echo esc_attr($value); ?>"
                                    <?php echo $key === 'client_secret' ? 'autocomplete="new-password"' : ''; ?>
                                    <?php disabled($constant); ?>>
                                <?php if ($constant) : ?>
                                    <p class="description">Défini dans wp-config.php.</p>
                                <?php elseif ($help !== '') : ?>
                                    <p class="description"><?php echo esc_html($help); ?></p>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </table>
                <?php submit_button(); ?>
            </form>
        </div>
        <?php
    }
}
