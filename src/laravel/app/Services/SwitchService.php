<?php

namespace App\Services;

use App\Models\Device;
use App\Models\NetworkNeighbour;
use App\Models\ValueDefinition;
use App\Support\LiveUpdates;
use App\Support\MacVendor;
use App\Support\NetworkMap;
use App\Support\Signing;
use App\Support\ValueRecorder;
use GuzzleHttp\Cookie\CookieJar;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Http;
use Throwable;

/**
 * The ports of a switch: the server decides what is requested and reads the answers; the agent of its network only makes
 * the requests (the ingress proxy of Device::pingTargetsFor, agents 1.37.0+) and never interprets them. Two kinds: a switch
 * without SNMP (TP-Link Easy Smart, the pages of its web interface, the way check_tplink reads them) and any device with
 * SNMP v1 or v2c (agents 1.39.0+): the user gives only the community, the rest is found out from the answers (the version,
 * what the device is, the interface table, the MAC table), all of it in standard MIBs. The password (the community of SNMP)
 * is stored encrypted (APP_KEY), and goes to the agent encrypted with the public key of that agent, so only it can read it.
 *
 * The ports are measured values of the ping-only device: switch.port.link (code of LINKS, name = the port), switch.port.bad
 * (bad packets, TX + RX), switch.port.tx / switch.port.rx (good packets, at most every 10 minutes), switch.ports.up.
 */
class SwitchService
{
    /** Failed reads in a row after which the agent is passed over for this device, and for how long. */
    public const READ_FAILURES = 3;

    public const READ_SKIP_SECONDS = 900;

    /** Agents from this version make the requests of a probe. */
    public const VERSION = '1.37.0';

    /** Agents from this version read a device over SNMP (v1 and v2c, strings in the answer). */
    public const SNMP_VERSION = '1.39.0';

    /** The kind of switch read from its web page (the setting switch.type). */
    public const TPLINK = 'tplink';

    /** The kind of switch set by the community alone (the value of the setting switch.type). */
    public const SNMP = 'snmp';

    /** The kinds of switch the portal reads from a web page, chosen by hand (the value of the setting switch.type). */
    public const TYPES = ['tplink' => 'TP-Link Easy Smart'];

    /** The SNMP versions the agent tries: the code it reports is the one of the protocol (0 = v1, 1 = v2c). */
    public const SNMP_VERSIONS = [0 => '1', 1 => '2c'];

    /**
     * The columns the agent walks and returns as lines `oid value` (a string as `oid x:hex`); the server reads them (parseSnmp,
     * snmpMacs, system). All of them are standard: SNMPv2-MIB (RFC 3418) the system, IF-MIB (RFC 2863) the interfaces,
     * BRIDGE-MIB (RFC 4188) and Q-BRIDGE-MIB (RFC 4363) the MAC table, so they are the same on every make.
     */
    public const SNMP_COLUMNS = [
        'sys_descr' => '1.3.6.1.2.1.1.1', 'sys_name' => '1.3.6.1.2.1.1.5',
        'type' => '1.3.6.1.2.1.2.2.1.3', 'status' => '1.3.6.1.2.1.2.2.1.8', 'speed' => '1.3.6.1.2.1.2.2.1.5', 'fast' => '1.3.6.1.2.1.31.1.1.1.15',
        'rx' => '1.3.6.1.2.1.2.2.1.11', 'rx_bad' => '1.3.6.1.2.1.2.2.1.14', 'tx' => '1.3.6.1.2.1.2.2.1.17', 'tx_bad' => '1.3.6.1.2.1.2.2.1.20',
        // The names of the interfaces (ifName, else ifDescr): a Linux router has bridges, VLANs, Wi-Fi and the ports of its CPU among its Ethernet interfaces.
        'if_name' => '1.3.6.1.2.1.31.1.1.1.1', 'if_descr' => '1.3.6.1.2.1.2.2.1.2',
        // The interface of each IPv4 address of the device (ipAdEntIfIndex of IP-MIB, the address is the index): an interface with an address is not
        // the CPU of a router (the eth2 of Turris is its WAN, eth0 and eth1 have no address). The 16th column, the most the agent walks.
        'ip_if' => '1.3.6.1.2.1.4.20.1.2',
        // The way out (agents 1.41.0+, more than 16 columns): the interface of the routes (ipCidrRouteIfIndex: the default route 0.0.0.0/0 has the next hop in its index)
        // and the ARP table (ipNetToMediaPhysAddress: the MAC of every neighbour, the interface and the address in the index): which device is in front of a router.
        'ip_route' => '1.3.6.1.2.1.4.24.4.1.5', 'arp_mac' => '1.3.6.1.2.1.4.22.1.2',
        // The table of MAC addresses (the last ones: a long table does not push the interfaces out): BRIDGE-MIB (index = the MAC), Q-BRIDGE-MIB
        // (index = VLAN and the MAC), and the bridge port => ifIndex of BRIDGE-MIB. Not every switch has them.
        'bridge_port' => '1.3.6.1.2.1.17.1.4.1.2', 'fdb' => '1.3.6.1.2.1.17.4.3.1.2', 'fdb_vlan' => '1.3.6.1.2.1.17.7.1.2.2.1.2',
    ];

    /** Agents from this version walk up to 24 columns (it was 16): the ones of the way out are sent to them only. */
    public const SNMP_ROUTE_VERSION = '1.41.0';

    /** The columns of the interface table (one row per ifIndex). */
    /**
     * Interfaces of the type Ethernet that are no ports of a switch (names, `*` is any characters, any case): the loopback, bridges, VLANs (`eth0.10`,
     * `lan@eth0`), Wi-Fi, tunnels, virtual machines and containers. Not ports either, by default: `eth0`, `eth1`… of a router that names its ports `lan0`,
     * `lan1`… (cpuPorts: they are the CPU). Each of them can be switched on in the SNMP window, and any other interface off.
     */
    public const VIRTUAL_INTERFACES = ['lo', 'br*', 'bridge*', 'veth*', 'docker*', 'virbr*', 'vnet*', 'lxc*', 'macvlan*', 'tun*', 'tap*', 'wg*', 'tailscale*', 'zt*', 'vlan*',
        '*.*', '*@*', 'ifb*', 'dummy*', 'bond*', 'teql*', 'gre*', 'sit*', 'ip6*', 'wlan*', 'wl[0-9]*', 'ath*', 'phy*'];

    private const SNMP_INTERFACE_COLUMNS = ['type' => 1, 'status' => 1, 'speed' => 1, 'fast' => 1, 'rx' => 1, 'rx_bad' => 1, 'tx' => 1, 'tx_bad' => 1];

    /** A port that has more MAC addresses behind it than this is a trunk to another switch: the devices are not paired with it. */
    private const MAX_MACS_ON_PORT = 16;

    /** link_status of the page of TP-Link: the code is stored, the name is shown. */
    public const LINKS = [0 => 'Down', 1 => 'Auto', 2 => '10M half', 3 => '10M full', 4 => '100M half', 5 => '100M full', 6 => '1000M full'];

    /** The most that is stored from a page, and how often the counters of good packets are (they change all the time). */
    private const MAX_PORTS = 64;

    private const COUNTER_SECONDS = 600;

    /** How long the switch stays logged in (it trusts the address of the agent after a login). */
    private const LOGIN_SECONDS = 600;

    private const PAGE = '/PortStatisticsRpm.htm';

    /** The link of a port set by hand: nothing reads it, so nothing is known about the cable. */
    public const MANUAL_LINK = -1;

    /** The agent reads the ports of the device (SNMP, or the web page of a TP-Link switch). */
    public static function reads(Device $device): bool
    {
        $type = (string) $device->switch_type;

        // SNMP has a community (the password) and no user.
        return $device->isPingOnly && ($type === self::SNMP || (isset(self::TYPES[$type]) && (string) $device->switch_user !== '')) && (string) $device->switch_password !== '';
    }

    /** The ports of a ping-only device set by hand (a switch without SNMP, a modem, a patch panel): how many, 0 when none. A device that is read has its own. */
    public static function manualPorts(Device $device): int
    {
        return $device->isPingOnly && ! self::reads($device) ? max(0, min(self::MAX_PORTS, (int) $device->switch_ports)) : 0;
    }

    /** The device has ports: read by the agent or set by hand. */
    public static function enabled(Device $device): bool
    {
        return self::reads($device) || self::manualPorts($device) > 0;
    }

    /** Sets how many ports a device has by hand (0 or null: none); the devices on the ports that are gone are taken off them. */
    public static function setPorts(Device $device, ?int $count): void
    {
        $count = $count === null || $count < 1 ? null : min($count, self::MAX_PORTS);
        $device->forceFill(['switch_ports' => $count])->save();
        Device::query()->whereSettingIn('lan.switch_device_id', [$device->id])->get()
            ->filter(fn (Device $other) => $other->switch_port === null || $other->switch_port > (int) $count)
            ->each(fn (Device $other) => self::unplug($other));
        LiveUpdates::device($device->id, 'switch');
    }

    /** The name of a link for the pages: the speed, or that nothing reads it. */
    public static function linkName(int $link): string
    {
        return $link === self::MANUAL_LINK ? __('Not read') : __(self::LINKS[$link] ?? 'Down');
    }

    public static function storePassword(string $password): string
    {
        return Crypt::encryptString($password);
    }

    /** The password of the switch, or the community of SNMP (null when it cannot be read). */
    public static function password(Device $device): ?string
    {
        try {
            return Crypt::decryptString((string) $device->switch_password);
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * The requests an agent makes to the switch, or null when it cannot (an older agent, no key, nothing set). TP-Link: the login
     * only when the last answer had no ports or after LOGIN_SECONDS, otherwise just the page. SNMP: the columns to walk and the
     * community (sealed for that agent), every time (UDP has no login).
     *
     * @return array{port: int, steps?: array<int, array<string, string>>, snmp?: array{secret: string, columns: array<int, string>, version?: int}}|null
     */
    public static function probe(Device $device, Device $relay): ?array
    {
        $snmp = (string) $device->switch_type === self::SNMP;
        if (! self::reads($device) || ! $relay->public_key || version_compare((string) $relay->agent_version, $snmp ? self::SNMP_VERSION : self::VERSION, '<')) {
            return null;
        }
        if ($snmp) {
            $secret = self::seal($relay, ['community' => self::password($device)]);

            // The version that answered last goes first (the agent tries the other one when it does not answer).
            $version = Cache::get(self::versionKey($device));

            return $secret === null ? null : ['port' => 161, 'snmp' => ['secret' => $secret, 'columns' => array_values(self::snmpColumns($relay))] + ($version === null ? [] : ['version' => $version])];
        }
        $steps = [['method' => 'GET', 'path' => self::PAGE]];
        if (! Cache::has(self::loginKey($device))) {
            $secret = self::seal($relay, ['username' => (string) $device->switch_user, 'password' => self::password($device)]);
            if ($secret === null) {
                return null;
            }
            array_unshift($steps, ['method' => 'POST', 'path' => '/logon.cgi', 'form' => ['logon' => 'Login'], 'secret' => $secret]);
            $steps[] = ['method' => 'GET', 'path' => self::PAGE];
        }

        return ['port' => 80, 'steps' => $steps];
    }

    /** The columns an agent is asked to walk: all of them, the ones of the way out only for an agent that walks more than 16. */
    public static function snmpColumns(Device $relay): array
    {
        $columns = self::SNMP_COLUMNS;
        if (version_compare((string) $relay->agent_version, self::SNMP_ROUTE_VERSION, '<')) {
            unset($columns['ip_route'], $columns['arp_mac']);
        }

        return $columns;
    }

    /** Fields (strings) encrypted with the public key of the agent (RSA-OAEP), null when it cannot be done. */
    public static function sealFor(Device $relay, array $fields): ?string
    {
        return self::seal($relay, $fields);
    }

    private static function seal(Device $relay, array $fields): ?string
    {
        $pem = Signing::publicKeyPem((array) $relay->public_key);
        if ($pem === null || in_array(null, $fields, true) || ! openssl_public_encrypt(json_encode($fields), $encrypted, $pem, OPENSSL_PKCS1_OAEP_PADDING)) {
            return null;
        }

        return base64_encode($encrypted);
    }

    private static function versionKey(Device $device): string
    {
        return 'snmp-version.'.$device->id;
    }

    private static function loginKey(Device $device): string
    {
        return 'switch-login.'.$device->id;
    }

    /**
     * What the walk found out about a device: the version that answered (remembered, the agent tries it first) and what the device says
     * about itself (the inventory `snmp` / `system`: name, description, version, only the changes).
     */
    private static function discovered(Device $device, string $body, mixed $version): void
    {
        $version = is_int($version) && isset(self::SNMP_VERSIONS[$version]) ? $version : null;
        if ($version !== null) {
            Cache::put(self::versionKey($device), $version, 86400);
        }
        $info = self::system($body);
        $version ??= Cache::get(self::versionKey($device));
        if ($version === null && $info['name'] === null && $info['descr'] === null) {
            return;
        }
        $device->recordInventory('snmp', 'system', $info + ['version' => $version === null ? null : self::SNMP_VERSIONS[$version]]);
        LiveUpdates::device($device->id, 'switch');
    }

    /** Sets the community of a ping-only device (SNMP on), or removes it (null: SNMP off). The old answers say nothing about the new one. */
    public static function setCommunity(Device $device, ?string $community): void
    {
        $device->forceFill([
            'switch_type' => $community === null ? null : self::SNMP,
            'switch_user' => null,
            'switch_password' => $community === null ? null : self::storePassword($community),
        ])->save();
        Cache::forget(self::versionKey($device));
        Cache::forget(self::macsKey($device));
    }

    /** A ping-only device whose MAC address is one of TP-Link (the vendor of its prefix): the web page of Easy Smart switches is offered for it only. */
    public static function isTpLink(Device $device): bool
    {
        return $device->isPingOnly && preg_match('/tp-?link/i', (string) MacVendor::lookup($device->ping_mac)) === 1;
    }

    /** Sets the user and the password of a TP-Link switch (the password is kept when null), or turns it off (no user). */
    public static function setTpLink(Device $device, ?string $user, ?string $password): void
    {
        $keep = (string) $device->switch_type === self::TPLINK ? $device->switch_password : null;
        $device->forceFill([
            'switch_type' => $user === null ? null : self::TPLINK,
            'switch_user' => $user,
            'switch_password' => $user === null ? null : ($password !== null ? self::storePassword($password) : $keep),
        ])->save();
        Cache::forget(self::loginKey($device));
    }

    /**
     * The Ethernet interfaces of an SNMP device with whether each is a port now (what the user switched on or off counts), for its window: [port, name, link,
     * port_by_default, is_port]. Empty before the first answer.
     *
     * @return array<int, array{port: int, name: ?string, link: int, port_by_default: bool, is_port: bool}>
     */
    public static function interfaces(Device $device): array
    {
        $off = self::patterns((string) $device->switch_hidden);
        $on = self::patterns((string) $device->switch_shown);

        return array_map(function (array $row) use ($off, $on) {
            $name = $row['name'] ?? null;
            $row['is_port'] = $name === null ? (bool) $row['port_by_default'] : ($row['port_by_default'] ? ! self::matches($name, $off) : self::matches($name, $on));

            return $row;
        }, (array) (($device->latestInventory('snmp', 'interfaces') ?? [])['interfaces'] ?? []));
    }

    /** What the device said about itself, null before the first answer: name, descr, version. */
    public static function info(Device $device): ?array
    {
        return $device->latestInventory('snmp', 'system');
    }

    /**
     * The ports in the answer of the page of TP-Link, null when it is not one (the login page, another model).
     *
     * @return array<int, array{port: int, enabled: bool, link: int, tx: int, tx_bad: int, rx: int, rx_bad: int}>|null
     */
    public static function parse(string $body): ?array
    {
        if (! preg_match('/max_port_num\s*=\s*(\d+)/', $body, $count) || ! preg_match('/link_status:\[(.*?)\],/s', $body, $link) || ! preg_match('/pkts:\[(.*?)\]/s', $body, $pkts)) {
            return null;
        }
        $ports = (int) $count[1];
        $states = preg_match('/state:\[(.*?)\],/s', $body, $state) ? array_map('trim', explode(',', $state[1])) : [];
        $links = array_map('trim', explode(',', $link[1]));
        $packets = array_map('trim', explode(',', $pkts[1]));
        if ($ports < 1 || $ports > self::MAX_PORTS || count($links) < $ports || count($packets) < $ports * 4) {
            return null;
        }
        $rows = [];
        for ($i = 0; $i < $ports; $i++) {
            $rows[] = [
                'port' => $i + 1,
                'enabled' => ($states[$i] ?? '1') === '1',
                'link' => max(0, min(6, (int) $links[$i])),
                'tx' => max(0, (int) $packets[$i * 4]),
                'tx_bad' => max(0, (int) $packets[$i * 4 + 1]),
                'rx' => max(0, (int) $packets[$i * 4 + 2]),
                'rx_bad' => max(0, (int) $packets[$i * 4 + 3]),
            ];
        }

        return $rows;
    }

    /**
     * All the Ethernet interfaces (ifType 6) in the answer of an SNMP walk (lines `oid value` of the columns of SNMP_COLUMNS), with what is
     * known of them and whether they are a port by default: the port is the ifIndex, the name ifName (else ifDescr). Down unless ifOperStatus is
     * up; the link code is the speed (ifHighSpeed, else ifSpeed): 1000 Mb/s and more 1000M full, 100 Mb/s 100M full, less 10M full (the duplex
     * is not read, full is assumed).
     *
     * @return array<int, array{port: int, name: ?string, port_by_default: bool, link: int, tx: int, tx_bad: int, rx: int, rx_bad: int}>
     */
    public static function snmpInterfaces(string $body): array
    {
        $interfaces = [];
        $names = [];
        // The interfaces that have an IPv4 address.
        $addressed = [];
        foreach (self::snmpLines($body) as [$column, $index, $value]) {
            if ($column === 'ip_if') {
                if (is_int($value)) {
                    $addressed[$value] = true;
                }

                continue;
            }
            if (! ctype_digit($index) || (int) $index < 1) {
                continue;
            }
            if (isset(self::SNMP_INTERFACE_COLUMNS[$column]) && is_int($value)) {
                $interfaces[(int) $index][$column] = $value;
            } elseif (in_array($column, ['if_name', 'if_descr'], true) && is_string($value)) {
                $name = trim((string) preg_replace('/[\x00-\x20\x7f]+/', ' ', mb_convert_encoding($value, 'UTF-8', 'UTF-8')));
                if ($name !== '') {
                    $names[(int) $index][$column] = mb_substr($name, 0, 64);
                }
            }
        }
        ksort($interfaces);
        $ethernet = [];
        foreach ($interfaces as $index => $values) {
            if (($values['type'] ?? null) === 6) {
                $ethernet[$index] = $names[$index]['if_name'] ?? $names[$index]['if_descr'] ?? null;
            }
        }
        // A router that names its ports lan0, lan1…: eth0, eth1… are its CPU (the links to its switch chip), except the one that has an address: the WAN
        // (the eth2 of Turris and Omnia, a network card of its own beside the switch chip).
        $cpu = count(array_filter($ethernet, fn (?string $name) => $name !== null && preg_match('/^(lan|port|swp)\d+$/i', $name) === 1)) >= 3;
        $rows = [];
        foreach ($ethernet as $index => $name) {
            $values = $interfaces[$index];
            $mbit = $values['fast'] ?? intdiv($values['speed'] ?? 0, 1000000);
            $rows[] = [
                'port' => $index,
                'name' => $name,
                'port_by_default' => $name === null || ! (self::matches($name, self::VIRTUAL_INTERFACES) || ($cpu && ! isset($addressed[$index]) && preg_match('/^eth\d+$/i', $name) === 1)),
                'enabled' => true,
                'link' => ($values['status'] ?? 2) !== 1 ? 0 : ($mbit >= 1000 ? 6 : ($mbit >= 100 ? 5 : 3)),
                'tx' => $values['tx'] ?? 0,
                'tx_bad' => $values['tx_bad'] ?? 0,
                'rx' => $values['rx'] ?? 0,
                'rx_bad' => $values['rx_bad'] ?? 0,
            ];
        }

        return $rows;
    }

    /**
     * The ports in the answer of an SNMP walk: the Ethernet interfaces that are ports by default (snmpInterfaces) except the ones the user
     * switched off ($off, names) and with the ones the user switched on ($on, names). Null when there are none.
     *
     * @return array<int, array{port: int, name: ?string, enabled: bool, link: int, tx: int, tx_bad: int, rx: int, rx_bad: int}>|null
     */
    public static function parseSnmp(string $body, string $off = '', string $on = ''): ?array
    {
        $off = self::patterns($off);
        $on = self::patterns($on);
        $rows = [];
        foreach (self::snmpInterfaces($body) as $row) {
            $name = $row['name'];
            $port = $name === null ? $row['port_by_default'] : ($row['port_by_default'] ? ! self::matches($name, $off) : self::matches($name, $on));
            if ($port && count($rows) < self::MAX_PORTS) {
                unset($row['port_by_default']);
                $rows[] = $row;
            }
        }

        return $rows === [] ? null : $rows;
    }

    /** The patterns of a list of names (commas, spaces, lines): `*` is any characters, `?` one. */
    public static function patterns(string $list): array
    {
        return array_values(array_filter(preg_split('/[\s,;]+/', mb_strtolower($list)), fn (string $pattern) => $pattern !== ''));
    }

    private static function matches(string $name, array $patterns): bool
    {
        foreach ($patterns as $pattern) {
            if (fnmatch($pattern, mb_strtolower($name))) {
                return true;
            }
        }

        return false;
    }

    /**
     * The lines `oid value` of an SNMP walk as [column name, the rest of the OID (the index), value]: a number is an int, a string
     * (`x:hex` in the answer) its bytes.
     *
     * @return \Generator<int, array{0: string, 1: string, 2: int|string}>
     */
    private static function snmpLines(string $body): \Generator
    {
        $columns = array_flip(self::SNMP_COLUMNS);
        foreach (preg_split('/\R/', $body) as $line) {
            if (! preg_match('/^(1(?:\.\d+)+) (\d+|x:(?:[0-9a-f]{2})*)$/', trim($line), $match)) {
                continue;
            }
            foreach ($columns as $oid => $name) {
                if (str_starts_with($match[1], $oid.'.')) {
                    yield [$name, substr($match[1], strlen($oid) + 1), str_starts_with($match[2], 'x:') ? (string) hex2bin(substr($match[2], 2)) : (int) $match[2]];

                    break;
                }
            }
        }
    }

    /**
     * The way out of a router in the answer of an SNMP walk: its default route (0.0.0.0/0: the next hop is in the index of the route) with the interface it leaves by (its
     * name and its own address there) and the MAC address of the next hop from the ARP table. Null without a default route (nothing in front of it, or an agent that does
     * not read the routes).
     *
     * @return array{index: int, interface: ?string, address: ?string, via: string, mac: ?string}|null
     */
    public static function uplink(string $body): ?array
    {
        $route = null;
        $addresses = [];
        $macs = [];
        $names = [];
        foreach (self::snmpLines($body) as [$column, $index, $value]) {
            if ($column === 'ip_route' && is_int($value) && preg_match('/^0\.0\.0\.0\.0\.0\.0\.0\.\d+\.(\d+\.\d+\.\d+\.\d+)$/', $index, $match) === 1 && filter_var($match[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                $route ??= ['index' => $value, 'via' => $match[1]];
            } elseif ($column === 'ip_if' && is_int($value) && filter_var($index, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                $addresses[$value][] = $index;
            } elseif ($column === 'arp_mac' && is_string($value) && strlen($value) === 6 && preg_match('/^(\d+)\.(\d+\.\d+\.\d+\.\d+)$/', $index, $match) === 1) {
                $macs[$match[1].'|'.$match[2]] = strtoupper(implode(':', str_split(bin2hex($value), 2)));
            } elseif (in_array($column, ['if_name', 'if_descr'], true) && ctype_digit($index) && is_string($value)) {
                $name = trim((string) preg_replace('/[\x00-\x20\x7f]+/', ' ', mb_convert_encoding($value, 'UTF-8', 'UTF-8')));
                if ($name !== '') {
                    $names[(int) $index][$column] = mb_substr($name, 0, 64);
                }
            }
        }
        if ($route === null) {
            return null;
        }

        return [
            'index' => $route['index'],
            'interface' => $names[$route['index']]['if_name'] ?? $names[$route['index']]['if_descr'] ?? null,
            'address' => $addresses[$route['index']][0] ?? null,
            'via' => $route['via'],
            'mac' => $macs[$route['index'].'|'.$route['via']] ?? null,
        ];
    }

    /**
     * What the device says about itself (the system group): its name and description, null for what it did not say. Control
     * characters are removed, the text is cut.
     *
     * @return array{name: ?string, descr: ?string}
     */
    public static function system(string $body): array
    {
        $info = ['name' => null, 'descr' => null];
        foreach (self::snmpLines($body) as [$column, , $value]) {
            if (is_string($value) && in_array($column, ['sys_name', 'sys_descr'], true)) {
                $text = trim((string) preg_replace('/[\x00-\x20\x7f]+/', ' ', mb_convert_encoding($value, 'UTF-8', 'UTF-8')));
                $info[$column === 'sys_name' ? 'name' : 'descr'] ??= $text === '' ? null : mb_substr($text, 0, 255);
            }
        }

        return $info;
    }

    /**
     * The MAC addresses a switch has learned on each port of an SNMP walk, by the number of the port (ifIndex): the table of BRIDGE-MIB
     * and of Q-BRIDGE-MIB, the bridge port turned into the ifIndex. Only the ports in $ports; the MAC addresses that are no unicast address
     * are left out.
     *
     * @param  array<int, array{port: int}>  $ports
     * @return array<int, array<int, string>>
     */
    public static function snmpMacs(string $body, array $ports): array
    {
        $bridge = [];
        $learned = [];
        foreach (self::snmpLines($body) as [$column, $index, $value]) {
            if ($column === 'bridge_port' && is_int($value) && ctype_digit($index)) {
                $bridge[(int) $index] = $value;
            } elseif ($column === 'fdb' || $column === 'fdb_vlan') {
                $arcs = array_map('intval', explode('.', $index));
                $arcs = array_slice($arcs, -6);
                if (is_int($value) && count($arcs) === 6 && max($arcs) <= 255 && $value > 0) {
                    $learned[] = [implode(':', array_map(fn (int $arc) => sprintf('%02X', $arc), $arcs)), $value];
                }
            }
        }
        $known = array_flip(array_column($ports, 'port'));
        $byPort = [];
        foreach ($learned as [$mac, $bridgePort]) {
            $port = $bridge[$bridgePort] ?? $bridgePort;
            $mac = NetworkNeighbour::normalizeMac($mac);
            if ($mac !== null && isset($known[$port])) {
                $byPort[$port][$mac] = $mac;
            }
        }

        return array_map('array_values', $byPort);
    }

    /**
     * What the agent got from the probes ([{id, status, body, error}]): only for the devices it was asked about. Returns how
     * many ended in ports.
     */
    public static function record(Device $relay, mixed $probes): int
    {
        if (! is_array($probes)) {
            return 0;
        }
        $targets = collect(Device::pingTargetsFor($relay))->filter(fn (array $target) => isset($target['probe']))->pluck('id')->all();
        $taken = 0;
        foreach (array_slice($probes, 0, 4) as $probe) {
            $probe = self::decoded($probe);
            $id = is_array($probe) && is_int($probe['id'] ?? null) ? $probe['id'] : null;
            if ($id === null || ! in_array($id, $targets, true)) {
                continue;
            }
            $device = Device::query()->where('kind', 'ping')->find($id);
            // A Proxmox host the agent reads for the server (its probe has bodies of API calls, not a page or SNMP).
            if ($device !== null && ProxmoxService::enabled($device) && ! self::reads($device)) {
                $read = ProxmoxService::ingest($device, $probe);
                $read && $taken++;
                self::readResult($device, $relay, $read);

                continue;
            }
            if ($device === null) {
                continue;
            }
            $read = self::apply($device, is_string($probe['body'] ?? null) ? $probe['body'] : null, $probe['version'] ?? null);
            $read && $taken++;
            self::readResult($device, $relay, $read);
        }

        return $taken;
    }

    /**
     * A probe whose bodies the agent sent as base64 (`encoding`, agents 1.52.4+: a web application firewall takes the HTML of a router page for an
     * attack) with the bodies as text again; one that is not valid base64 loses the body. Older agents send the text and no `encoding`.
     */
    public static function decoded(mixed $probe): mixed
    {
        if (! is_array($probe) || ($probe['encoding'] ?? null) !== 'base64') {
            return $probe;
        }
        $text = fn (mixed $body) => is_string($body) && ($raw = base64_decode($body, true)) !== false ? $raw : null;
        if (array_key_exists('body', $probe)) {
            $probe['body'] = $text($probe['body']);
        }
        if (is_array($probe['bodies'] ?? null)) {
            $probe['bodies'] = array_map(fn ($row) => is_array($row) ? array_replace($row, ['body' => $text($row['body'] ?? null)]) : $row, $probe['bodies']);
        }

        return $probe;
    }

    /**
     * Which agent reads a device is remembered: the one that read it last stays its reader (Device::pingAssignments), and one that fails
     * READ_FAILURES times in a row (the community or the login is not allowed from its address, a firewall) is passed over for READ_SKIP_SECONDS,
     * then the next agent of the network reads it. Still one reader at a time, never two.
     */
    public static function readResult(Device $device, Device $relay, bool $read): void
    {
        $fails = 'read-fails.'.$device->id.'.'.$relay->id;
        if ($read) {
            Cache::forget($fails);
            Cache::forget('read-skip.'.$device->id.'.'.$relay->id);
            Cache::put('read-relay.'.$device->id, $relay->id, now()->addDays(30));

            return;
        }
        $count = (int) Cache::get($fails, 0) + 1;
        Cache::put($fails, $count, now()->addHour());
        if ($count >= self::READ_FAILURES) {
            Cache::forget($fails);
            Cache::put('read-skip.'.$device->id.'.'.$relay->id, true, now()->addSeconds(self::READ_SKIP_SECONDS));
            if (Cache::get('read-relay.'.$device->id) === $relay->id) {
                Cache::forget('read-relay.'.$device->id);
            }
        }
    }

    /**
     * What a device answered (the page of a TP-Link switch, or the lines of an SNMP walk), from the agent or read by the server: the ports, the interfaces,
     * the MACs. True when it ended in ports.
     */
    private static function apply(Device $device, ?string $body, mixed $version): bool
    {
        $snmp = (string) $device->switch_type === self::SNMP;
        $ports = $body === null ? null : ($snmp ? self::parseSnmp($body, (string) $device->switch_hidden, (string) $device->switch_shown) : self::parse($body));
        if ($snmp && $body !== null) {
            self::discovered($device, $body, $version);
            // Every Ethernet interface with its name and whether it is a port by default (the window lets the user switch each on or off).
            $device->recordInventory('snmp', 'interfaces', ['interfaces' => array_map(fn (array $row) => ['port' => $row['port'], 'name' => $row['name'], 'link' => $row['link'], 'port_by_default' => $row['port_by_default']], self::snmpInterfaces($body))]);
        }
        if ($snmp && $body !== null && ($uplink = self::uplink($body)) !== null) {
            $device->recordInventory('snmp', 'uplink', $uplink);
            LiveUpdates::device($device->id, 'switch');
        }
        if ($ports === null) {
            // The next request logs in again.
            Cache::forget(self::loginKey($device));

            return false;
        }
        if (! $snmp) {
            Cache::put(self::loginKey($device), true, self::LOGIN_SECONDS);
        }
        self::store($device, $ports);
        if ($snmp) {
            self::pair($device, self::snmpMacs($body, $ports));
        }

        return true;
    }

    /**
     * An agent in the network of the device can read it (it is assigned, has the key and a version that makes the request): then only the agent asks, the server
     * never reads it in its place, also when the agent fails (its error is the one of the device).
     */
    public static function agentReads(Device $device): bool
    {
        $relay = $device->pingRelay();

        return $relay !== null && self::probe($device, $relay) !== null;
    }

    /** The ping-only devices the server has to read itself: no agent can (none in their network, or one that is too old). */
    public static function directDevices()
    {
        return Device::query()->where('kind', 'ping')->whereHasSetting('switch.password')->get()
            ->filter(fn (Device $device) => self::reads($device) && ! self::agentReads($device));
    }

    /**
     * The server reads the device itself (TP-Link: the pages over HTTP; SNMP: the walk over UDP from the server), the same as the agent would for it, and
     * stores it the same way. True when it ended in ports.
     */
    public static function readDirect(Device $device): bool
    {
        if (! self::reads($device) || filter_var((string) $device->ping_address, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        $address = (string) $device->ping_address;
        try {
            if ((string) $device->switch_type === self::SNMP) {
                $community = self::password($device);
                $first = Cache::get(self::versionKey($device)) === 0 ? [0, 1] : [1, 0];
                $columns = array_values(self::SNMP_COLUMNS);
                foreach ($first as $version) {
                    try {
                        return self::apply($device, SnmpClient::walk($address, 161, (string) $community, $columns, $version), $version);
                    } catch (\RuntimeException $e) {
                        $error = $e;
                    }
                }
                throw $error;
            }
            // TP-Link: the login (kept for LOGIN_SECONDS on the switch) and the page, with the cookies of this read.
            $http = Http::withOptions(['cookies' => new CookieJar, 'allow_redirects' => false])->timeout(5)->connectTimeout(3);
            $base = 'http://'.(str_contains($address, ':') ? '['.$address.']' : $address);
            if (! Cache::has(self::loginKey($device))) {
                $http->asForm()->post($base.'/logon.cgi', ['logon' => 'Login', 'username' => (string) $device->switch_user, 'password' => (string) self::password($device)]);
            }

            return self::apply($device, mb_substr($http->get($base.self::PAGE)->body(), 0, 262144), null);
        } catch (Throwable $e) {
            // Not an error of the device page: the switch is not reachable from the server (a network the server is not in); an agent may read it.
            Cache::forget(self::loginKey($device));

            return false;
        }
    }

    /** @param  array<int, array>  $ports */
    private static function store(Device $device, array $ports): void
    {
        $counters = ValueDefinition::query()->where('valuable_type', $device->getMorphClass())->where('valuable_id', $device->id)->where('key', 'switch.port.tx')->orderByDesc('last_at')->first();
        $withCounters = $counters?->last_at === null || $counters->last_at->lt(now()->subSeconds(self::COUNTER_SECONDS));
        $values = [['key' => 'switch.ports.up', 'value' => count(array_filter($ports, fn (array $port) => $port['link'] >= 2))]];
        foreach ($ports as $port) {
            $name = (string) $port['port'];
            $values[] = ['key' => 'switch.port.link', 'name' => $name, 'value' => $port['enabled'] ? $port['link'] : 0];
            $values[] = ['key' => 'switch.port.bad', 'name' => $name, 'value' => $port['tx_bad'] + $port['rx_bad']];
            if ($withCounters) {
                $values[] = ['key' => 'switch.port.tx', 'name' => $name, 'value' => $port['tx']];
                $values[] = ['key' => 'switch.port.rx', 'name' => $name, 'value' => $port['rx']];
            }
        }
        ValueRecorder::record($device->getMorphClass(), $device->id, $values);
        if ((string) $device->switch_type === self::SNMP) {
            // Which interfaces are the ports now (the values of the ones that are not stay as history) and their names.
            $names = [];
            foreach ($ports as $port) {
                if (($port['name'] ?? null) !== null) {
                    $names[(string) $port['port']] = $port['name'];
                }
            }
            $device->recordInventory('snmp', 'ports', ['ports' => array_column($ports, 'port'), 'names' => $names]);
        }
        LiveUpdates::device($device->id, 'switch');
    }

    /**
     * The label of a port as it is written on the device: `lan0` is 0, `wan` and the port a router leaves by (its default route) is WAN, any other name
     * leaves the number (the ifIndex over SNMP, the number of the port of a switch without names, TP-Link). The number stays the key of the port.
     */
    public static function portLabel(?string $name, int $number, bool $wan = false): string
    {
        if ($wan || ($name !== null && preg_match('/^wan\d*$/i', $name) === 1)) {
            return 'WAN';
        }
        if ($name !== null && preg_match('/^(?:lan|port|swp|p)[\s_-]?(\d{1,3})$/i', $name, $match) === 1) {
            return (string) (int) $match[1];
        }

        return (string) $number;
    }

    /** The label of the port of a device for the pages ("0" for lan0), the number when the port or its name is not known. */
    public static function labelOf(Device $device, int $port): string
    {
        foreach (self::ports($device) ?? [] as $row) {
            if ($row['port'] === $port) {
                return $row['label'];
            }
        }

        return (string) $port;
    }

    /**
     * The last ports of a switch for the pages, null when none were read.
     *
     * @return array<int, array{port: int, name: ?string, label: string, link: int, bad: int, tx: ?int, rx: ?int}>|null
     */
    public static function ports(Device $device): ?array
    {
        // Set by hand: the numbers only (the link is not read).
        if (self::manualPorts($device) > 0) {
            return array_map(fn (int $number) => ['port' => $number, 'name' => null, 'label' => (string) $number, 'link' => self::MANUAL_LINK, 'bad' => 0, 'tx' => null, 'rx' => null], range(1, self::manualPorts($device)));
        }
        $definitions = ValueDefinition::query()->where('valuable_type', $device->getMorphClass())->where('valuable_id', $device->id)
            ->whereIn('key', ['switch.port.link', 'switch.port.bad', 'switch.port.tx', 'switch.port.rx'])->get();
        if ($definitions->isEmpty()) {
            return null;
        }
        $ports = [];
        foreach ($definitions as $definition) {
            $number = (int) $definition->name;
            $ports[$number] ??= ['port' => $number, 'name' => null, 'link' => 0, 'bad' => 0, 'tx' => null, 'rx' => null];
            $field = ['switch.port.link' => 'link', 'switch.port.bad' => 'bad', 'switch.port.tx' => 'tx', 'switch.port.rx' => 'rx'][$definition->key];
            $ports[$number][$field] = $definition->last_value === null ? $ports[$number][$field] : (int) $definition->last_value;
        }
        // Over SNMP: only the interfaces that are the ports now (an interface that was one before and is ignored now keeps its history, it is not shown), with their names.
        $known = (string) $device->switch_type === self::SNMP ? $device->latestInventory('snmp', 'ports') : null;
        if ($known !== null) {
            $numbers = array_map('intval', (array) ($known['ports'] ?? []));
            $ports = array_filter($ports, fn (array $port) => in_array($port['port'], $numbers, true));
            foreach ($ports as $number => $port) {
                $ports[$number]['name'] = ((array) ($known['names'] ?? []))[(string) $number] ?? null;
            }
        }
        ksort($ports);
        // The port a router leaves by (its default route over SNMP) is its WAN.
        $uplink = (string) $device->switch_type === self::SNMP ? ($device->latestInventory('snmp', 'uplink')['index'] ?? null) : null;
        foreach ($ports as $number => $port) {
            $ports[$number]['label'] = self::portLabel($port['name'], $number, $uplink === $number);
        }

        return $ports === [] ? null : array_values($ports);
    }

    private static function macsKey(Device|int $switch): string
    {
        return 'switch-macs.'.($switch instanceof Device ? $switch->id : $switch);
    }

    /** The MAC addresses of a device: its interfaces, the followed one of a ping-only device, the one of its Wake-on-LAN settings. */
    private static function macsOf(Device $device): array
    {
        $interfaces = $device->isPingOnly ? [] : $device->networks;
        $macs = [];
        foreach ([$device->ping_mac, $device->wake_mac, ...array_column($interfaces, 'Mac')] as $mac) {
            if ($mac = NetworkNeighbour::normalizeMac($mac)) {
                $macs[$mac] = $mac;
            }
        }

        return array_values($macs);
    }

    /**
     * Plugs the devices into the ports where their MAC address is learned (a switch with a MAC table, read over SNMP): the switch
     * and the port are set like by hand, marked `auto`. A device seen by several switches goes to the port with the fewest MAC addresses
     * behind it (the nearest one; a trunk to another switch has many), and none when two are equal. Not touched: a device plugged in by
     * hand and one taken off a port by hand (`off`). The tables are kept in the cache for an hour (the pairing needs the tables of all
     * switches) and the devices are looked at again when one changes, or every 10 minutes.
     *
     * @param  array<int, array<int, string>>  $byPort  the MAC addresses by port of this switch
     */
    public static function pair(Device $switch, array $byPort): int
    {
        Cache::put(self::macsKey($switch), $byPort, 3600);
        $hash = md5(json_encode($byPort));
        if (Cache::get('switch-macs-hash.'.$switch->id) === $hash) {
            return 0;
        }
        Cache::put('switch-macs-hash.'.$switch->id, $hash, 600);

        // Where each MAC address is seen: [switch id, port, how many MAC addresses are on that port].
        $seen = [];
        foreach (Device::query()->where('kind', 'ping')->whereSettingIn('switch.type', [self::SNMP])->pluck('id') as $id) {
            foreach (Cache::get(self::macsKey((int) $id), []) as $port => $macs) {
                foreach ($macs as $mac) {
                    $seen[$mac][] = ['switch' => (int) $id, 'port' => (int) $port, 'count' => count($macs)];
                }
            }
        }
        $changed = 0;
        foreach (Device::all() as $device) {
            if ($device->switch_auto === 'off' || ($device->switch_id !== null && $device->switch_auto !== 'auto')) {
                continue;
            }
            $places = collect(self::macsOf($device))->flatMap(fn (string $mac) => $seen[$mac] ?? [])
                ->reject(fn (array $place) => $place['switch'] === $device->id || $place['count'] > self::MAX_MACS_ON_PORT)
                ->sortBy('count')->values();
            $best = $places->first();
            if ($best === null || ($places->count() > 1 && $places[1]['count'] === $best['count'] && ($places[1]['switch'] !== $best['switch'] || $places[1]['port'] !== $best['port']))) {
                continue;
            }
            if ($device->switch_id === $best['switch'] && $device->switch_port === $best['port']) {
                continue;
            }
            $before = $device->switch_id;
            $device->forceFill(['switch_id' => $best['switch'], 'switch_port' => $best['port'], 'switch_remote_port' => null, 'switch_auto' => 'auto'])->save();
            foreach (array_unique(array_filter([$before, $best['switch']])) as $id) {
                LiveUpdates::device($id, 'switch');
            }
            LiveUpdates::device($device->id, 'settings');
            $changed++;
        }

        return $changed;
    }

    /** Takes a device off its port by hand: one that was paired by the MAC address is not paired again (`off`). */
    public static function unplug(Device $device): void
    {
        $device->forceFill(['switch_id' => null, 'switch_port' => null, 'switch_remote_port' => null, 'switch_auto' => $device->switch_auto === 'auto' ? 'off' : null])->save();
    }

    /**
     * The devices that can be plugged into a port of the switch: the ones of its network (the network map) that have no port
     * yet, and the ones already on this port.
     *
     * @return array<int, array{id: int, name: string, address: string, selected: bool, remote: ?int, ports: array<int, array{port: int, name: ?string}>}>
     */
    public static function candidates(Device $switch, int $port): array
    {
        $networks = collect(NetworkMap::build()['networks']);
        $network = $networks->first(fn (array $network) => collect($network['devices'])->contains('id', $switch->id));
        if ($network === null) {
            return [];
        }
        $devices = Device::query()->whereKey(collect($network['members'])->pluck('id')->reject($switch->id)->all())->get()->keyBy('id');
        $rows = [];
        foreach ($network['members'] as $member) {
            $device = $devices->get($member['id']);
            if ($device === null) {
                continue;
            }
            $here = $device->switch_id === $switch->id && $device->switch_port === $port;
            if ($device->switch_id === null || $here) {
                $rows[] = ['id' => $device->id, 'name' => $member['name'], 'address' => $member['address'], 'selected' => $here, 'remote' => $here ? $device->switch_remote_port : null, 'ports' => self::portNumbers($device)];
            }
        }
        // The routers of the other networks of the same site (a modem behind or beside it: its address is in another network, but the cable is in
        // a port of this switch).
        $others = $networks->filter(fn (array $other) => $other['site'] === $network['site'] && $other['id'] !== $network['id'] && ($other['gatewayId'] ?? null) !== null);
        foreach ($others->pluck('gatewayId')->unique()->reject(fn ($id) => $id === $switch->id || collect($rows)->contains('id', $id)) as $id) {
            $device = Device::query()->where('kind', 'ping')->find($id);
            $here = $device !== null && $device->switch_id === $switch->id && $device->switch_port === $port;
            if ($device !== null && ($device->switch_id === null || $here)) {
                $rows[] = ['id' => $device->id, 'name' => $device->displayName, 'address' => (string) $device->ping_address, 'selected' => $here, 'remote' => $here ? $device->switch_remote_port : null, 'ports' => self::portNumbers($device)];
            }
        }

        return $rows;
    }

    /**
     * Sets which devices are on a port: the selected ones (of the candidates) are plugged into it, the ones that were on it and are not
     * selected any more are not. Each can say the port of its own the cable goes into (`$remote`, device id => port; optional, none = not said).
     * Returns how many devices changed.
     *
     * @param  array<int, mixed>  $selected  device ids
     * @param  array<int|string, mixed>  $remote
     */
    public static function assign(Device $switch, int $port, array $selected, array $remote = []): int
    {
        $selected = array_map('intval', $selected);
        $changed = 0;
        foreach (self::candidates($switch, $port) as $candidate) {
            $device = Device::find($candidate['id']);
            $wanted = in_array($candidate['id'], $selected, true);
            // The port of the device: a number from 1 to 64, else not said.
            $number = (int) ($remote[$candidate['id']] ?? 0);
            $number = $number >= 1 && $number <= self::MAX_PORTS ? $number : null;
            if ($device === null || ($wanted === $candidate['selected'] && (! $wanted || $number === $candidate['remote']))) {
                continue;
            }
            if ($wanted) {
                // By hand now: the MAC table does not move it any more.
                $device->forceFill(['switch_id' => $switch->id, 'switch_port' => $port, 'switch_remote_port' => $number, 'switch_auto' => null])->save();
            } else {
                self::unplug($device);
            }
            $changed++;
        }
        if ($changed > 0) {
            LiveUpdates::device($switch->id, 'switch');
        }

        return $changed;
    }

    /** The ports of a device that has them (read or set by hand), for the choice of its port: [port, name]. */
    public static function portNumbers(Device $device): array
    {
        return $device->isPingOnly && self::enabled($device) ? array_map(fn (array $port) => ['port' => $port['port'], 'name' => $port['name'] ?? null, 'label' => $port['label'], 'link' => $port['link']], self::ports($device) ?? []) : [];
    }

    /** The devices of a deleted switch are not plugged into it any more (a setting has no foreign key). */
    public static function forget(Device $switch): void
    {
        Device::query()->whereSettingIn('lan.switch_device_id', [$switch->id])->get()
            ->each(fn (Device $device) => $device->forceFill(['switch_id' => null, 'switch_port' => null, 'switch_remote_port' => null, 'switch_auto' => null])->save());
        Cache::forget(self::macsKey($switch));
    }

    /**
     * What the map shows on the card of a switch: its ports with the link and the devices plugged into each, or null for a
     * device that is no switch.
     *
     * @param  Collection<int, Device>  $plugged  the devices plugged into this switch (switch_id)
     * @return array{id: int, ports: array<int, array<string, mixed>>, empty: string}|null
     */
    public static function mapCard(Device $device, $plugged): ?array
    {
        if (! self::enabled($device)) {
            return null;
        }
        $ports = [];
        foreach (self::ports($device) ?? [] as $port) {
            $onPort = $plugged->where('switch_port', $port['port'])->values();
            $on = $onPort->map(fn (Device $other) => $other->displayName)->all();
            $link = self::linkName($port['link']);
            $ports[] = $port + [
                'devices' => $onPort->map(fn (Device $other) => ['name' => $other->displayName, 'url' => route('devices', ['selectedDeviceId' => $other->id])])->all(),
                'link_name' => $link,
                'heading' => __(':switch: port :port', ['switch' => $device->displayName, 'port' => $port['label']]).($port['name'] && $port['name'] !== $port['label'] ? ' ('.$port['name'].')' : ''),
                'title' => implode(' · ', array_filter([
                    __('Port :port', ['port' => $port['label']]), $port['name'] !== $port['label'] ? $port['name'] : null, $link,
                    $port['bad'] > 0 ? trans_choice(':count bad packet|:count bad packets', $port['bad']) : null,
                    $on === [] ? null : implode(', ', $on),
                ])),
            ];
        }

        // Devices plugged into a port the card does not have (a port that was one once: the numbers of the interfaces changed, a port that is switched off now): a
        // placeholder port of its own, so there is a button that opens the dialog to take the device off it.
        if ($ports !== []) {
            $known = array_column($ports, 'port');
            foreach ($plugged->filter(fn (Device $other) => $other->switch_port !== null && ! in_array($other->switch_port, $known, true))->groupBy('switch_port')->sortKeys() as $number => $onPort) {
                $number = (int) $number;
                $ports[] = [
                    'port' => $number, 'name' => null, 'label' => (string) $number, 'link' => 0, 'bad' => 0, 'tx' => null, 'rx' => null, 'missing' => true,
                    'devices' => $onPort->map(fn (Device $other) => ['name' => $other->displayName, 'url' => route('devices', ['selectedDeviceId' => $other->id])])->values()->all(),
                    'link_name' => __('Not a port now'),
                    'heading' => __(':switch: port :port', ['switch' => $device->displayName, 'port' => $number]),
                    'title' => __('Port :port', ['port' => $number]).' · '.__('Not a port of this device now: click to take the device off it').' · '.$onPort->map(fn (Device $other) => $other->displayName)->implode(', '),
                ];
            }
        }

        return [
            'id' => $device->id, 'ports' => $ports, 'empty' => __('Ports not read yet'),
            // The texts of the dropdown of a port (network-map.js).
            'labels' => [
                'bad' => __('Bad packets'), 'tx' => __('Sent (TX)'), 'rx' => __('Received (RX)'),
                'devices' => __('Plugged into the port'), 'none' => __('No device on this port'), 'hint' => __('Click to choose the devices on this port'),
            ],
        ];
    }

    /** A port reading older than this does not say anything (the switch or its agent is not answering). */
    private const FRESH_SECONDS = 600;

    /**
     * The port a device is plugged into (by hand) and its link now, null when it is plugged into none, the switch is gone or not
     * answering, or the ports were not read lately.
     *
     * @return array{switch: Device, port: int, link: int, name: string}|null
     */
    public static function plugState(Device $device): ?array
    {
        if ($device->switch_id === null || $device->switch_port === null) {
            return null;
        }
        $switch = Device::query()->where('kind', 'ping')->find($device->switch_id);
        if ($switch === null || $switch->offline || ! self::enabled($switch)) {
            return null;
        }
        $link = ValueDefinition::query()->where('valuable_type', $switch->getMorphClass())->where('valuable_id', $switch->id)
            ->where('key', 'switch.port.link')->where('name', (string) $device->switch_port)->first();
        if ($link === null || $link->last_value === null || $link->last_at === null || $link->last_at->lt(now()->subSeconds(self::FRESH_SECONDS))) {
            return null;
        }

        return ['switch' => $switch, 'port' => $device->switch_port, 'link' => (int) $link->last_value, 'name' => $switch->displayName];
    }

    /**
     * What the ports card of a switch shows (partials/device/switch-ports): its ports, whether it is read by SNMP, what it says about
     * itself, whether it is set by hand only, and the devices plugged into the ports by hand (the network map), by the port.
     *
     * @return array{ports: ?array, snmp: bool, info: ?array, manual: bool, plugged: Collection}
     */
    public static function view(Device $device): array
    {
        $ports = self::enabled($device) ? self::ports($device) : null;
        $snmp = (string) $device->switch_type === self::SNMP;

        return [
            'ports' => $ports,
            'snmp' => $snmp,
            // What an SNMP device says about itself (name, description) and the version that answered.
            'info' => $snmp ? self::info($device) : null,
            // Set by hand (nothing reads it): the ports and what is plugged into them, no link and no packets.
            'manual' => ! self::reads($device),
            'plugged' => $ports === null ? collect() : Device::query()->whereSettingIn('lan.switch_device_id', [$device->id])->get()->groupBy(fn ($other) => $other->switch_port),
        ];
    }
}
