<?php

namespace App\Services;

use RuntimeException;

/**
 * SNMP v1 / v2c read only (GetNext, GetBulk) in PHP, for the devices the server reads itself (the same walk as `Invoke-SnmpWalk` of the agent, the same
 * answer: the lines `oid value` and `oid x:hex` that SwitchService reads). No SET, no extension needed. The community is the secret: it is not logged.
 */
class SnmpClient
{
    private const MAX_LINES = 2000;

    private const MAX_COLUMNS = 24;

    /**
     * @param  array<int, string>  $columns  OIDs to walk (digits and dots)
     * @param  int  $version  1 = v2c (GetBulk), 0 = v1 (GetNext)
     * @return string lines `oid value`
     *
     * @throws RuntimeException when the device does not answer or the answer is not SNMP
     */
    public static function walk(string $address, int $port, string $community, array $columns, int $version, float $seconds = 12.0): string
    {
        if (filter_var($address, FILTER_VALIDATE_IP) === false) {
            throw new RuntimeException('The address of the device is not valid');
        }
        $host = str_contains($address, ':') ? '['.$address.']' : $address;
        $socket = @stream_socket_client('udp://'.$host.':'.$port, $errno, $error, 2);
        if ($socket === false) {
            throw new RuntimeException('SNMP: '.$error);
        }
        stream_set_timeout($socket, 2);
        $deadline = microtime(true) + $seconds;
        $lines = [];
        $requestId = random_int(1000, 2000000000);
        try {
            foreach (array_slice($columns, 0, self::MAX_COLUMNS) as $column) {
                if (preg_match('/^1(\.[0-9]{1,10}){3,20}$/', (string) $column) !== 1) {
                    throw new RuntimeException('An OID the server does not read');
                }
                $current = (string) $column;
                $finished = false;
                for ($round = 0; $round < ($version === 1 ? 40 : 800) && ! $finished; $round++) {
                    if (microtime(true) > $deadline) {
                        throw new RuntimeException('The SNMP walk took too long');
                    }
                    $requestId++;
                    fwrite($socket, self::request($version, $community, $requestId, $current, 20));
                    $reply = fread($socket, 65535);
                    if ($reply === false || $reply === '') {
                        throw new RuntimeException('no answer from the device (the community, the version, or SNMP is not allowed from the server)');
                    }
                    $answer = self::response($reply, $version);
                    if ($answer['id'] !== $requestId) {
                        continue;
                    }
                    if ($answer['items'] === []) {
                        break;
                    }
                    foreach ($answer['items'] as $item) {
                        if ($item['end'] || ! str_starts_with($item['oid'], $column.'.')) {
                            $finished = true;
                            break;
                        }
                        if ($item['value'] !== '') {
                            $lines[] = $item['oid'].' '.$item['value'];
                        }
                        $current = $item['oid'];
                    }
                    if (count($lines) >= self::MAX_LINES) {
                        break;
                    }
                }
            }
        } finally {
            fclose($socket);
        }

        return implode("\n", $lines);
    }

    /** A request for the OID after $oid: v2c a GetBulkRequest of $repetitions values, v1 a GetNextRequest. */
    public static function request(int $version, string $community, int $requestId, string $oid, int $repetitions): string
    {
        $pair = self::value(0x30, self::oid($oid).chr(5).chr(0));
        $list = self::value(0x30, $pair);
        $tag = $version === 1 ? 0xA5 : 0xA1;
        $pdu = self::value($tag, self::integer($requestId).self::integer(0).self::integer($version === 1 ? $repetitions : 0).$list);

        return self::value(0x30, self::integer($version).self::value(0x04, $community).$pdu);
    }

    /**
     * @return array{id: int, items: array<int, array{oid: string, value: string, end: bool}>}
     *
     * @throws RuntimeException
     */
    public static function response(string $bytes, int $version): array
    {
        $message = self::element($bytes, 0);
        if ($message['tag'] !== 0x30) {
            throw new RuntimeException('Not an SNMP answer');
        }
        $versionElement = self::element($bytes, $message['start']);
        $community = self::element($bytes, $versionElement['end']);
        $pdu = self::element($bytes, $community['end']);
        if ($pdu['tag'] !== 0xA2) {
            throw new RuntimeException('Not an SNMP response');
        }
        $id = self::element($bytes, $pdu['start']);
        $status = self::element($bytes, $id['end']);
        $index = self::element($bytes, $status['end']);
        $list = self::element($bytes, $index['end']);
        $errorStatus = (int) self::number($bytes, $status['start'], $status['end'], false);
        $requestId = (int) self::number($bytes, $id['start'], $id['end'], false);
        // SNMPv1 ends a walk with the error noSuchName (2): no bindings.
        if ($errorStatus === 2 && $version === 0) {
            return ['id' => $requestId, 'items' => []];
        }
        if ($errorStatus !== 0) {
            throw new RuntimeException('SNMP error '.$errorStatus);
        }
        $items = [];
        $offset = $list['start'];
        while ($offset < $list['end']) {
            $pair = self::element($bytes, $offset);
            $offset = $pair['end'];
            $oid = self::element($bytes, $pair['start']);
            $value = self::element($bytes, $oid['end']);
            $text = '';
            $end = false;
            if (in_array($value['tag'], [0x80, 0x81, 0x82], true)) {
                $end = true;
            } elseif ($value['tag'] === 0x02) {
                $text = self::number($bytes, $value['start'], $value['end'], true);
            } elseif (in_array($value['tag'], [0x41, 0x42, 0x43, 0x46], true)) {
                $text = self::number($bytes, $value['start'], $value['end'], false);
            } elseif ($value['tag'] === 0x04) {
                $text = 'x:'.bin2hex(substr($bytes, $value['start'], min(255, $value['end'] - $value['start'])));
            }
            $items[] = ['oid' => self::oidText($bytes, $oid['start'], $oid['end']), 'value' => $text, 'end' => $end];
        }

        return ['id' => $requestId, 'items' => $items];
    }

    private static function value(int $tag, string $content): string
    {
        $length = strlen($content);
        $header = $length < 128 ? chr($length) : ($length < 256 ? chr(0x81).chr($length) : chr(0x82).chr($length >> 8).chr($length & 255));

        return chr($tag).$header.$content;
    }

    private static function integer(int $value): string
    {
        $bytes = pack('N', $value & 0xFFFFFFFF);
        $first = 0;
        while ($first < 3 && $bytes[$first] === "\0" && (ord($bytes[$first + 1]) & 0x80) === 0) {
            $first++;
        }

        return self::value(0x02, substr($bytes, $first));
    }

    private static function oid(string $oid): string
    {
        $arcs = array_map('intval', explode('.', $oid));
        $out = chr(40 * $arcs[0] + $arcs[1]);
        foreach (array_slice($arcs, 2) as $arc) {
            $stack = chr($arc & 0x7F);
            $arc >>= 7;
            while ($arc > 0) {
                $stack = chr(($arc & 0x7F) | 0x80).$stack;
                $arc >>= 7;
            }
            $out .= $stack;
        }

        return self::value(0x06, $out);
    }

    /** @return array{tag: int, start: int, end: int} */
    private static function element(string $bytes, int $offset): array
    {
        if ($offset + 2 > strlen($bytes)) {
            throw new RuntimeException('Short SNMP answer');
        }
        $tag = ord($bytes[$offset]);
        $length = ord($bytes[$offset + 1]);
        $start = $offset + 2;
        if ($length >= 128) {
            $count = $length & 0x7F;
            if ($count < 1 || $count > 3 || $start + $count > strlen($bytes)) {
                throw new RuntimeException('Bad SNMP length');
            }
            $length = 0;
            for ($i = 0; $i < $count; $i++) {
                $length = ($length << 8) | ord($bytes[$start + $i]);
            }
            $start += $count;
        }
        if ($start + $length > strlen($bytes)) {
            throw new RuntimeException('Short SNMP answer');
        }

        return ['tag' => $tag, 'start' => $start, 'end' => $start + $length];
    }

    /** A number as decimal text (a Counter64 does not fit an integer: it is a float then, written without exponent). */
    private static function number(string $bytes, int $start, int $end, bool $signed): string
    {
        $number = 0;
        for ($i = $start; $i < $end; $i++) {
            $number = $number * 256 + ord($bytes[$i]);
        }
        if ($signed && $end > $start && (ord($bytes[$start]) & 0x80) !== 0) {
            $number -= 256 ** ($end - $start);
        }

        return is_float($number) ? sprintf('%.0f', $number) : (string) $number;
    }

    private static function oidText(string $bytes, int $start, int $end): string
    {
        if ($end <= $start) {
            return '';
        }
        $first = ord($bytes[$start]);
        $parts = [intdiv($first, 40), $first % 40];
        $value = 0;
        for ($i = $start + 1; $i < $end; $i++) {
            $byte = ord($bytes[$i]);
            $value = ($value << 7) | ($byte & 0x7F);
            if (($byte & 0x80) === 0) {
                $parts[] = $value;
                $value = 0;
            }
        }

        return implode('.', $parts);
    }
}
