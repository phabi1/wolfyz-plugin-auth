<?php

/*
Plugin Name: Wolf Auth
Description: Connexion au site avec le compte du club (OpenID Connect, serveur d’authentification Wolfyz). Remplace « OpenID Connect Generic ».
Author: Phabi1
Version: 0.1.0
Author URI: http://www.rollerlesloups.fr/
Requires PHP: 8.2
Text Domain: wolf-auth
*/

if (!defined('ABSPATH')) {
    exit;
}

require __DIR__ . '/vendor/autoload.php';

define('WOLF_AUTH_PLUGIN_VERSION', '0.1.0');

register_activation_hook(__FILE__, static function (): void {
    (new \Wolf\Auth\Migration())->run();
});

(new \Wolf\Auth\Plugin())->run();
