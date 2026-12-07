<?php

namespace Wolf\Auth;

class Plugin
{
    public function run(): void
    {
        (new Login())->register();
        (new Migration())->register();
        if (is_admin()) {
            (new Admin\SettingsPage())->register();
        }
    }
}
