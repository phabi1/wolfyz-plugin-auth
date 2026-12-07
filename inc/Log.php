<?php

namespace Wolf\Auth;

/**
 * Sign-in failures in the PHP error log. Never logs a token.
 */
class Log
{
    public static function error(string $event, \Throwable $e, ?int $userId = null): void
    {
        $code = $e instanceof AuthException ? $e->errorCode : get_class($e);
        error_log(sprintf(
            '[wolf-auth] %s: %s (%s)%s',
            $event,
            $code,
            $e->getMessage(),
            $userId ? ' user ' . $userId : '',
        ));
    }
}
