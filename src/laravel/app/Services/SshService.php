<?php

namespace App\Services;

use Closure;
use RuntimeException;
use Symfony\Component\Process\Process;

/**
 * Runs one command on a host over SSH with the `ssh` of the system (key only, no password, no prompt) and makes the key it uses. The host key is
 * trusted on the first connection and then pinned (the known_hosts text is kept with the device): a changed key is a refused connection.
 * The arguments go to the process as a list (no shell on this side); the command is made by the code, never by a user.
 */
class SshService
{
    /** A test replaces the run of ssh: fn (array $target, string $command, int $timeout): array{exit: int, output: string, known_hosts: string} */
    public static ?Closure $runner = null;

    /**
     * A new key pair for a host: the private key (PEM, kept encrypted by the caller) and the line for its authorized_keys.
     *
     * @return array{private: string, public: string}
     */
    public static function keyPair(string $comment = 'heimguard'): array
    {
        $key = openssl_pkey_new(['private_key_bits' => 3072, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        if ($key === false || ! openssl_pkey_export($key, $private)) {
            throw new RuntimeException(__('The key could not be made.'));
        }
        $rsa = openssl_pkey_get_details($key)['rsa'];
        $mpint = fn (string $bytes) => pack('N', strlen($bytes) + (ord($bytes[0]) & 0x80 ? 1 : 0)).(ord($bytes[0]) & 0x80 ? "\0" : '').$bytes;
        $blob = pack('N', 7).'ssh-rsa'.$mpint($rsa['e']).$mpint($rsa['n']);

        return ['private' => $private, 'public' => 'ssh-rsa '.base64_encode($blob).' '.preg_replace('/[^A-Za-z0-9._-]/', '', $comment)];
    }

    /** The SHA256 fingerprint of the key of a known_hosts line (as ssh prints it), null when there is none. */
    public static function fingerprint(string $knownHosts): ?string
    {
        foreach (preg_split('/\R/', trim($knownHosts)) as $line) {
            $parts = preg_split('/\s+/', trim($line));
            if (count($parts) >= 3 && ($key = base64_decode($parts[2], true)) !== false) {
                return $parts[1].' SHA256:'.rtrim(base64_encode(hash('sha256', $key, true)), '=');
            }
        }

        return null;
    }

    /**
     * @param  array{host: string, port: int, user: string, key: string, known_hosts: string}  $target
     * @return array{exit: int, output: string, known_hosts: string} known_hosts: the file after the run (the key seen at the first connection)
     */
    public static function run(array $target, string $command, int $timeout = 600): array
    {
        if (self::$runner !== null) {
            return (self::$runner)($target, $command, $timeout);
        }
        if (filter_var($target['host'], FILTER_VALIDATE_IP) === false || preg_match('/^[a-z_][a-z0-9_-]{0,31}$/', $target['user']) !== 1 || $target['port'] < 1 || $target['port'] > 65535) {
            throw new RuntimeException(__('The address, port or user of the SSH connection is not valid.'));
        }
        $directory = sys_get_temp_dir().'/heimguard-ssh-'.bin2hex(random_bytes(8));
        mkdir($directory, 0700);
        $keyFile = $directory.'/key';
        $hostsFile = $directory.'/known_hosts';
        try {
            file_put_contents($keyFile, rtrim($target['key'])."\n");
            chmod($keyFile, 0600);
            file_put_contents($hostsFile, $target['known_hosts']);
            chmod($hostsFile, 0600);
            $process = new Process([
                'ssh', '-i', $keyFile, '-p', (string) $target['port'],
                '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'PasswordAuthentication=no', '-o', 'KbdInteractiveAuthentication=no',
                '-o', 'ConnectTimeout=10', '-o', 'HashKnownHosts=no', '-o', 'LogLevel=ERROR',
                '-o', 'UserKnownHostsFile='.$hostsFile, '-o', 'StrictHostKeyChecking='.(trim($target['known_hosts']) === '' ? 'accept-new' : 'yes'),
                $target['user'].'@'.$target['host'], $command,
            ], null, ['HOME' => $directory], null, $timeout);
            $process->run();

            return ['exit' => (int) $process->getExitCode(), 'output' => $process->getOutput().$process->getErrorOutput(), 'known_hosts' => (string) file_get_contents($hostsFile)];
        } finally {
            foreach ([$keyFile, $hostsFile] as $file) {
                if (is_file($file)) {
                    @unlink($file);
                }
            }
            @rmdir($directory);
        }
    }
}
