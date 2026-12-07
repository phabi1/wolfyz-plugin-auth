<?php

namespace Wolf\Auth;

/**
 * Finds the WordPress account of a club account (claims of the ID token),
 * links it or creates it.
 *
 * 1. The account already linked to the subject ("sub") of the club account.
 * 2. Otherwise the account with the same email, only when the auth server has
 *    verified that email: else anyone could take over a WordPress account by
 *    signing up on the auth server with its email.
 * 3. Otherwise a new account, with the default role of WordPress.
 *
 * WordPress roles are managed in WordPress, never from the club account.
 */
class UserLinker
{
    public const SUBJECT_META = 'wolf_auth_subject';

    /**
     * @param array<string, mixed> $claims
     */
    public function userFor(array $claims): \WP_User
    {
        $subject = (string) $claims['sub'];
        $email = sanitize_email((string) ($claims['email'] ?? ''));

        $user = $this->findBySubject($subject);
        if ($user === null) {
            if ($email === '') {
                throw new AuthException('no-email', 'The club account has no email (scope "email" missing?).');
            }
            $user = get_user_by('email', $email) ?: null;
            if ($user !== null) {
                if (($claims['email_verified'] ?? false) !== true) {
                    throw new AuthException('email-not-verified', 'Existing account, email not verified on the auth server.');
                }
                if ($this->subjectOf($user->ID) !== null) {
                    throw new AuthException('linked-to-other-account', 'The WordPress account is linked to another club account.');
                }
            } else {
                $user = $this->create($claims, $email);
            }
            update_user_meta($user->ID, self::SUBJECT_META, $subject);
        }

        $this->updateProfile($user, $claims, $email);

        return $user;
    }

    public function subjectOf(int $userId): ?string
    {
        $subject = get_user_meta($userId, self::SUBJECT_META, true);

        return is_string($subject) && $subject !== '' ? $subject : null;
    }

    private function findBySubject(string $subject): ?\WP_User
    {
        $users = get_users([
            'meta_key' => self::SUBJECT_META,
            'meta_value' => $subject,
            'number' => 1,
            'count_total' => false,
        ]);

        return $users[0] ?? null;
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function create(array $claims, string $email): \WP_User
    {
        $userId = wp_insert_user([
            'user_login' => $this->uniqueLogin($email),
            'user_email' => $email,
            'user_pass' => wp_generate_password(32, true, true),
            'first_name' => (string) ($claims['given_name'] ?? ''),
            'last_name' => (string) ($claims['family_name'] ?? ''),
            'display_name' => $this->displayName($claims, $email),
            'nickname' => $this->displayName($claims, $email),
            'role' => get_option('default_role', 'subscriber'),
        ]);
        if (is_wp_error($userId)) {
            throw new AuthException('user-creation-failed', $userId->get_error_message());
        }

        return new \WP_User($userId);
    }

    /**
     * Names follow the club account; the email too, unless another WordPress
     * account already uses it.
     *
     * @param array<string, mixed> $claims
     */
    private function updateProfile(\WP_User $user, array $claims, string $email): void
    {
        $changes = [];
        foreach (['first_name' => 'given_name', 'last_name' => 'family_name'] as $field => $claim) {
            $value = (string) ($claims[$claim] ?? '');
            if ($value !== '' && $value !== $user->$field) {
                $changes[$field] = $value;
            }
        }
        $displayName = $this->displayName($claims, '');
        if ($displayName !== '' && $displayName !== $user->display_name) {
            $changes['display_name'] = $displayName;
        }
        if ($email !== '' && strcasecmp($email, $user->user_email) !== 0) {
            $owner = get_user_by('email', $email);
            if (!$owner || $owner->ID === $user->ID) {
                $changes['user_email'] = $email;
            }
        }
        if ($changes) {
            // The auth server already told the user about an email change.
            add_filter('send_email_change_email', '__return_false');
            wp_update_user(['ID' => $user->ID] + $changes);
            remove_filter('send_email_change_email', '__return_false');
        }
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function displayName(array $claims, string $fallback): string
    {
        $name = trim((string) ($claims['name'] ?? ''));
        if ($name === '') {
            $name = trim(($claims['given_name'] ?? '') . ' ' . ($claims['family_name'] ?? ''));
        }

        return $name !== '' ? $name : $fallback;
    }

    /** Login from the part of the email before "@", made unique. */
    private function uniqueLogin(string $email): string
    {
        $base = sanitize_user(strstr($email, '@', true) ?: $email, true);
        $base = $base !== '' ? substr($base, 0, 50) : 'membre';
        $login = $base;
        for ($i = 2; username_exists($login); $i++) {
            $login = $base . $i;
        }

        return $login;
    }
}
