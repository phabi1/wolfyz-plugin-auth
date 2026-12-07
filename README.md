# Wolf Auth

Connexion au site WordPress avec le compte du club (serveur d'authentification Wolfyz, OpenID Connect). Remplace le plugin « OpenID Connect Generic » (daggerhart).

## Fonctionnement

- `wp-login.php` envoie directement vers le serveur d'auth (flux authorization code + PKCE). Le formulaire WordPress reste accessible en secours sur `wp-login.php?local=1`.
- Au retour (`wp-login.php?action=wolf-auth`), l'ID token est vérifié (signature JWKS, `iss`, `aud`, `nonce`, dates), puis le compte WordPress est retrouvé :
  1. par le lien déjà fait (meta `wolf_auth_subject` = `sub`) ;
  2. sinon par l'email, **seulement si** `email_verified` est vrai ;
  3. sinon un compte est créé avec le rôle par défaut de WordPress.
- Les rôles WordPress restent gérés dans WordPress. Prénom, nom, nom affiché et email suivent le compte du club à chaque connexion.
- Les jetons sont dans la meta `wolf_auth_tokens`. Le jeton d'accès est renouvelé quand on le demande et qu'il expire (pas à chaque page), avec un verrou pour que deux requêtes ne dépensent pas le même refresh token.
- La déconnexion WordPress déconnecte aussi du serveur d'auth (`/signout`), qui renvoie vers l'accueil du site.

## API pour les autres plugins

- `wolf_auth_access_token(?int $userId = null): ?string`
- `wolf_auth_subject(?int $userId = null): ?string`
- `wolf_auth_client_credentials(): array`

## Réglages

Réglages > Wolf Auth, ou constantes dans `wp-config.php` (prioritaires) : `WOLF_AUTH_ISSUER`, `WOLF_AUTH_SERVER_URL`, `WOLF_AUTH_CLIENT_ID`, `WOLF_AUTH_CLIENT_SECRET`.

## Mise en place

1. Sur le serveur d'auth, ajouter aux `redirect_uris` du client `wordpress` : `https://<site>/wp-login.php?action=wolf-auth` et `https://<site>/` (retour de déconnexion).
2. Déployer le plugin, puis l'activer. À l'activation, il reprend les réglages, les liens de comptes et les refresh tokens du plugin daggerhart, puis désactive ce dernier.
3. Déployer wolf-api, qui lit les jetons via wolf-auth.

Les dépendances (`firebase/php-jwt`) sont installées par `composer install`, en CI au déploiement.
