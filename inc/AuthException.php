<?php

namespace Wolf\Auth;

/**
 * Failed sign-in. The code is shown to the user (and in the logs) to tell the
 * causes apart; the message is for the logs only.
 */
class AuthException extends \RuntimeException
{
    public function __construct(public readonly string $errorCode, string $message = '')
    {
        parent::__construct($message !== '' ? $message : $errorCode);
    }
}
