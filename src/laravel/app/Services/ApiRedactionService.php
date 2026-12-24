<?php

namespace App\Services;

/**
 * What the read-only API (`/api/v1`) never hands out: the secrets and certificates of a device. The resources of the API
 * name the fields they return, this is the second line for the free-form JSON (the report of the agent, the data of an
 * inventory row, a finding or an event): a key that looks like a secret is dropped wherever it is.
 */
class ApiRedactionService
{
    /** A key (any case) that contains one of these is removed, with everything below it. */
    private const SENSITIVE = '/secret|passw|passphrase|token|community|credential|private[_-]?key|api[_-]?key|auth[_-]?key|signature|certificate|cert(?!ified)|keystore|fingerprint|public[_-]?key|cookie|bearer|psk/i';

    /**
     * Keys that match the pattern and hold no secret (an exact name, a yes / no): "sshd accepts passwords" is what the finding
     * posture.ssh-password is about, and without it the finding could not be checked against the inventory.
     */
    private const HARMLESS = ['SshPasswordAuthentication'];

    /** @return mixed the value without the sensitive keys */
    public static function clean(mixed $value): mixed
    {
        if (! is_array($value)) {
            return $value;
        }
        $clean = [];
        foreach ($value as $key => $item) {
            if (is_string($key) && preg_match(self::SENSITIVE, $key) === 1 && ! (in_array($key, self::HARMLESS, true) && (is_bool($item) || $item === null))) {
                continue;
            }
            $clean[$key] = self::clean($item);
        }

        return $clean;
    }
}
