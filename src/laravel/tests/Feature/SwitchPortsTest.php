<?php

namespace Tests\Feature;

use App\Models\Device;
use App\Models\User;
use App\Services\SwitchService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Livewire\Livewire;
use Tests\Concerns\SignsDeviceRequests;
use Tests\TestCase;

/** The ports of a switch without SNMP: the agent of its network is the proxy, the server makes the requests and reads the answers. */
class SwitchPortsTest extends TestCase
{
    use RefreshDatabase;
    use SignsDeviceRequests;

    private const PAGE = "var max_port_num = 5;\nvar tmp_info = {\nstate:[1,1,1,1,0],\nlink_status:[6,0,5,0,0],\npkts:[100,1,200,2, 0,0,0,0, 30,0,40,3, 0,0,0,0, 0,0,0,0]\n};";

    private function relay(string $version = '1.37.0', string $token = 'relay'): Device
    {
        $device = new Device;
        $device->token = hash('sha256', $token);
        $device->name = 'nas';
        $device->data = json_encode(['machine' => ['Hostname' => 'nas', 'AgentVersion' => $version, 'Platform' => 'linux', 'ScriptsEnabled' => true, 'Drives' => [], 'Networks' => [
            ['Name' => 'eth0', 'Type' => 'lan', 'Connected' => true, 'Status' => 'Up', 'Mac' => 'AA-BB-CC-DD-EE-01', 'IPAddresses' => ['192.168.1.5'], 'Addresses' => [['Address' => '192.168.1.5', 'PrefixLength' => 24]]],
        ]]]);
        $device->save();
        $this->registerDeviceKey($device);
        Device::recordHeartbeat($device->id);

        return $device->fresh();
    }

    private function switchDevice(bool $configured = true, string $token = 'switch'): Device
    {
        $device = new Device;
        $device->forceFill(['kind' => 'ping', 'name' => 'switch', 'os' => '', 'token' => hash('sha256', $token), 'ping_address' => '192.168.1.8', 'ping_prefix' => 24]);
        if ($configured) {
            $device->forceFill(['switch_type' => 'tplink', 'switch_user' => 'admin', 'switch_password' => SwitchService::storePassword('s3cret')]);
        }
        $device->save();

        return $device->fresh();
    }

    public function test_the_page_of_the_switch_is_read_into_ports(): void
    {
        $ports = SwitchService::parse(self::PAGE);

        $this->assertCount(5, $ports);
        $this->assertSame([1, true, 6, 100, 1, 200, 2], [$ports[0]['port'], $ports[0]['enabled'], $ports[0]['link'], $ports[0]['tx'], $ports[0]['tx_bad'], $ports[0]['rx'], $ports[0]['rx_bad']]);
        $this->assertSame([5, false], [$ports[4]['port'], $ports[4]['enabled']]);
        $this->assertSame([3, 5, 30, 40, 3], [$ports[2]['port'], $ports[2]['link'], $ports[2]['tx'], $ports[2]['rx'], $ports[2]['rx_bad']]);
        // The login page, or another model: not ports.
        $this->assertNull(SwitchService::parse('<html>logonInfo</html>'));
        $this->assertNull(SwitchService::parse("var max_port_num = 5;\nlink_status:[1,2],\npkts:[1,2]"));
    }

    public function test_only_an_agent_that_can_gets_the_request_with_the_password_for_its_own_key_only(): void
    {
        $switch = $this->switchDevice();
        $relay = $this->relay();

        $probe = SwitchService::probe($switch, $relay);

        $this->assertSame(['POST', 'GET', 'GET'], array_column($probe['steps'], 'method'));
        $this->assertSame(['/logon.cgi', '/PortStatisticsRpm.htm', '/PortStatisticsRpm.htm'], array_column($probe['steps'], 'path'));
        $this->assertStringNotContainsString('s3cret', json_encode($probe));
        // Only the agent with the key reads it.
        $this->assertTrue(openssl_private_decrypt(base64_decode($probe['steps'][0]['secret']), $plain, $this->deviceKey(), OPENSSL_PKCS1_OAEP_PADDING));
        $this->assertSame(['username' => 'admin', 'password' => 's3cret'], json_decode($plain, true));
        // An older agent, or a device that is no switch, gets none.
        $this->assertNull(SwitchService::probe($switch, $this->relay('1.36.2', 'old')));
        $this->assertNull(SwitchService::probe($this->switchDevice(false, 'plain'), $relay));
        // The pings of the agent carry it.
        $this->assertArrayHasKey('probe', Device::pingTargetsFor($relay)[0]);
    }

    public function test_the_ports_the_agent_read_are_stored_and_the_login_is_not_repeated(): void
    {
        $switch = $this->switchDevice();
        $relay = $this->relay();
        Cache::flush();

        $taken = SwitchService::record($relay, [['id' => $switch->id, 'status' => 200, 'body' => self::PAGE, 'error' => null]]);

        $this->assertSame(1, $taken);
        $ports = SwitchService::ports($switch);
        $this->assertCount(5, $ports);
        $this->assertSame([6, 3, 200], [$ports[0]['link'], $ports[0]['bad'], $ports[0]['rx']]);
        $this->assertSame(2.0, $switch->latestValue('switch.ports.up'));
        // Logged in: just the page.
        $this->assertSame(['GET'], array_column(SwitchService::probe($switch, $relay)['steps'], 'method'));
        // An answer that is not the page (the switch forgot the login): the next request logs in again.
        $this->assertSame(0, SwitchService::record($relay, [['id' => $switch->id, 'status' => 200, 'body' => '<html>logon</html>', 'error' => null]]));
        $this->assertSame(['POST', 'GET', 'GET'], array_column(SwitchService::probe($switch, $relay)['steps'], 'method'));
        // Not a device the agent was given: dropped.
        $this->assertSame(0, SwitchService::record($relay, [['id' => 999999, 'status' => 200, 'body' => self::PAGE]]));
    }

    public function test_the_tplink_item_of_the_menu_is_only_for_a_device_with_a_tplink_mac_address(): void
    {
        $this->actingAs(User::factory()->create());
        $other = $this->pingDevice('printer', '00:11:22:33:44:55');
        $archer = $this->pingDevice('archer', '50:C7:BF:AA:BB:CC');

        $this->assertTrue(SwitchService::isTpLink($archer));
        $this->assertFalse(SwitchService::isTpLink($other));
        // The window opens for the one, 404 for the other (whatever is sent).
        Livewire::test(\App\Livewire\TplinkSettings::class, ['deviceId' => $archer->id])->assertOk();
        Livewire::test(\App\Livewire\TplinkSettings::class, ['deviceId' => $other->id])->assertNotFound();
        $this->assertNull($other->fresh()->switch_type);
        // A device that is read this way already keeps its window when its MAC address changes.
        $other->forceFill(['switch_type' => 'tplink', 'switch_user' => 'admin', 'switch_password' => SwitchService::storePassword('s3cret')])->save();
        Livewire::test(\App\Livewire\TplinkSettings::class, ['deviceId' => $other->id])->assertOk()->assertSet('user', 'admin')->assertSet('hasPassword', true);
    }

    public function test_a_tplink_switch_is_saved_with_the_password_encrypted_and_turned_off_with_an_empty_user(): void
    {
        $this->actingAs(User::factory()->create());
        $archer = $this->pingDevice('archer', '50:C7:BF:AA:BB:CC');

        Livewire::test(\App\Livewire\TplinkSettings::class, ['deviceId' => $archer->id])
            ->set('user', 'admin')
            ->call('save')
            ->assertHasErrors('user')
            ->set('password', 's3cret')
            ->call('save')
            ->assertHasNoErrors();

        $fresh = $archer->fresh();
        $this->assertSame(['tplink', 'admin'], [$fresh->switch_type, $fresh->switch_user]);
        $this->assertNotSame('s3cret', $fresh->switch_password);
        $this->assertTrue(SwitchService::enabled($fresh));
        // A blank password keeps the stored one; a new user name is saved.
        $stored = $fresh->switch_password;
        Livewire::test(\App\Livewire\TplinkSettings::class, ['deviceId' => $archer->id])->set('user', 'root')->call('save')->assertHasNoErrors();
        $this->assertSame(['root', $stored], [$archer->fresh()->switch_user, $archer->fresh()->switch_password]);
        Livewire::test(\App\Livewire\TplinkSettings::class, ['deviceId' => $archer->id])->set('password', 'n3w')->call('save');
        $this->assertNotSame($stored, $archer->fresh()->switch_password);
        // The Ping settings leave it alone.
        Livewire::test(\App\Livewire\PingSettings::class, ['deviceId' => $archer->id])->call('save')->assertHasNoErrors();
        $this->assertTrue(SwitchService::enabled($archer->fresh()));
        // No user name: not read any more, the device stays.
        Livewire::test(\App\Livewire\TplinkSettings::class, ['deviceId' => $archer->id])->set('user', '')->call('save')->assertHasNoErrors();
        $this->assertFalse(SwitchService::enabled($archer->fresh()));
        $this->assertNotNull(Device::find($archer->id));
    }

    private function snmpSwitch(string $community = 'public'): Device
    {
        $device = new Device;
        $device->forceFill(['kind' => 'ping', 'name' => 'snmp-switch', 'os' => '', 'token' => hash('sha256', 'snmp'), 'ping_address' => '192.168.1.9', 'ping_prefix' => 24,
            'switch_type' => 'snmp', 'switch_password' => SwitchService::storePassword($community)]);
        $device->save();

        return $device->fresh();
    }

    private function snmpAnswer(): string
    {
        $lines = [];
        // ifIndex 1: 1000 Mb/s up, 2: down, 3: 100 Mb/s up, 4: a VLAN (type 53), 5: 10 Gb/s up with ifHighSpeed missing speed.
        foreach ([1 => [6, 1, 1000], 2 => [6, 2, 0], 3 => [6, 1, 100], 4 => [53, 1, 0]] as $index => [$type, $status, $mbit]) {
            $lines[] = SwitchService::SNMP_COLUMNS['type'].".$index $type";
            $lines[] = SwitchService::SNMP_COLUMNS['status'].".$index $status";
            $lines[] = SwitchService::SNMP_COLUMNS['fast'].".$index $mbit";
            $lines[] = SwitchService::SNMP_COLUMNS['rx'].".$index ".($index * 10);
            $lines[] = SwitchService::SNMP_COLUMNS['tx'].".$index ".($index * 20);
            $lines[] = SwitchService::SNMP_COLUMNS['rx_bad'].".$index $index";
            $lines[] = SwitchService::SNMP_COLUMNS['tx_bad'].".$index 1";
        }
        $lines[] = SwitchService::SNMP_COLUMNS['type'].'.5 6';
        $lines[] = SwitchService::SNMP_COLUMNS['status'].'.5 1';
        $lines[] = SwitchService::SNMP_COLUMNS['speed'].'.5 100000000';

        return implode("\n", $lines);
    }

    public function test_the_snmp_table_is_read_into_ports(): void
    {
        $ports = SwitchService::parseSnmp($this->snmpAnswer());

        // The VLAN is no port; the port is the ifIndex.
        $this->assertSame([1, 2, 3, 5], array_column($ports, 'port'));
        $this->assertSame([6, 0, 5, 5], array_column($ports, 'link'));
        $this->assertSame([10, 20, 1, 1], [$ports[0]['rx'], $ports[0]['tx'], $ports[0]['rx_bad'], $ports[0]['tx_bad']]);
        $this->assertNull(SwitchService::parseSnmp(''));
        $this->assertNull(SwitchService::parseSnmp("1.3.6.1.2.1.2.2.1.3.1 53\nnot a line"));
    }

    /** The interface table of a Linux router (the Turris): the physical ports and everything else of the type Ethernet. */
    private function routerBody(): string
    {
        $c = SwitchService::SNMP_COLUMNS;
        $lines = [];
        $all = [[1, 'lo', 24], [2, 'eth0', 6], [3, 'lan0', 6], [4, 'lan1', 6], [5, 'lan2', 6], [6, 'lan3', 6], [7, 'lan4', 6], [8, 'wan', 6], [9, 'br-lan', 6], [10, 'wlan0', 6], [11, 'lan0.10', 6], [12, 'veth1a2b', 6]];
        foreach ($all as [$index, $name, $type]) {
            array_push($lines, $c['type'].".$index $type", $c['status'].".$index 1", $c['fast'].".$index 1000", $c['if_name'].".$index x:".bin2hex($name));
        }

        return implode("\n", $lines);
    }

    public function test_the_ports_of_a_router_are_found_without_its_cpu_bridges_wifi_and_virtual_interfaces(): void
    {
        $body = $this->routerBody();

        // The 6 ports of the router (lan0-4 and wan): not the CPU (eth0, it names its ports lan0…), the bridge, Wi-Fi, the VLAN, the virtual one, the loopback.
        $ports = SwitchService::parseSnmp($body);
        $this->assertSame(['lan0', 'lan1', 'lan2', 'lan3', 'lan4', 'wan'], array_column($ports, 'name'));
        $this->assertSame([3, 4, 5, 6, 7, 8], array_column($ports, 'port'));
        // Every Ethernet interface is known with whether it is a port by default (for the window).
        $all = collect(SwitchService::snmpInterfaces($body))->pluck('port_by_default', 'name');
        $this->assertSame(['eth0' => false, 'lan0' => true, 'wan' => true, 'br-lan' => false, 'wlan0' => false, 'lan0.10' => false, 'veth1a2b' => false], $all->only(['eth0', 'lan0', 'wan', 'br-lan', 'wlan0', 'lan0.10', 'veth1a2b'])->all());
        // The user switches one on and one off: what was ticked against the default (names, any case).
        $this->assertSame(['eth0', 'lan0', 'lan1', 'lan2', 'lan3', 'wan'], array_column(SwitchService::parseSnmp($body, 'LAN4', 'eth0'), 'name'));
        // A device that does not name its ports like that keeps its eth0, eth1…
        $c = SwitchService::SNMP_COLUMNS;
        $server = SwitchService::parseSnmp($c['type'].'.1 6'."\n".$c['if_name'].'.1 x:'.bin2hex('eth0')."\n".$c['type'].'.2 6'."\n".$c['if_name'].'.2 x:'.bin2hex('eth1')."\n".$c['type'].'.3 6'."\n".$c['if_name'].'.3 x:'.bin2hex('docker0'));
        $this->assertSame(['eth0', 'eth1'], array_column($server, 'name'));
        // ifDescr when there is no ifName; no names at all: every Ethernet interface, as before.
        $byDescr = SwitchService::parseSnmp($c['type'].'.1 6'."\n".$c['status'].'.1 1'."\n".$c['if_descr'].'.1 x:'.bin2hex('lan9'));
        $this->assertSame(['lan9'], array_column($byDescr, 'name'));
        $this->assertCount(2, SwitchService::parseSnmp($c['type'].'.1 6'."\n".$c['type'].'.2 6'));
        // The agent walks the columns of the names too (at most 24 columns, 16 for an agent older than 1.41.0).
        $this->assertLessThanOrEqual(24, count(SwitchService::SNMP_COLUMNS));
    }

    public function test_turris_has_six_ports_lan0_to_lan4_and_the_wan_eth2_not_its_cpu_links(): void
    {
        // As Turris answers (its switch chip: eth0 and eth1 are the links of the SoC to it, eth2 is the WAN with the address of the modem's network).
        $c = SwitchService::SNMP_COLUMNS;
        $lines = [];
        foreach ([[1, 'lo', 24], [2, 'eth0', 6], [3, 'eth1', 6], [4, 'eth2', 6], [5, 'lan0', 6], [6, 'lan1', 6], [7, 'lan2', 6], [8, 'lan3', 6], [9, 'lan4', 6], [12, 'br-guest-turris', 6], [13, 'br-lan', 6]] as [$index, $name, $type]) {
            array_push($lines, $c['type'].".$index $type", $c['status'].".$index 1", $c['if_name'].".$index x:".bin2hex($name));
        }
        // The addresses: the LAN on the bridge, the WAN on eth2, the guest network on its bridge.
        array_push($lines, $c['ip_if'].'.127.0.0.1 1', $c['ip_if'].'.192.168.1.1 13', $c['ip_if'].'.192.168.2.2 4', $c['ip_if'].'.10.111.222.1 12');
        $body = implode("\n", $lines);

        $this->assertSame(['eth2', 'lan0', 'lan1', 'lan2', 'lan3', 'lan4'], array_column(SwitchService::parseSnmp($body), 'name'));
        $this->assertSame([4, 5, 6, 7, 8, 9], array_column(SwitchService::parseSnmp($body), 'port'));
        // Without the addresses (not read yet): as before, the five of the switch chip.
        $without = implode("\n", array_filter($lines, fn (string $line) => ! str_starts_with($line, $c['ip_if'])));
        $this->assertSame(['lan0', 'lan1', 'lan2', 'lan3', 'lan4'], array_column(SwitchService::parseSnmp($without), 'name'));
        // The agent walks at most 24 columns.
        $this->assertLessThanOrEqual(24, count($c));
    }

    /** As Turris answers: the WAN eth2 with the address of the modem's network, the default route through the modem, its MAC address in the ARP table. */
    private function turrisBody(): string
    {
        $c = SwitchService::SNMP_COLUMNS;
        $lines = [];
        foreach ([[1, 'lo', 24], [2, 'eth0', 6], [3, 'eth1', 6], [4, 'eth2', 6], [5, 'lan0', 6], [6, 'lan1', 6], [7, 'lan2', 6], [8, 'lan3', 6], [9, 'lan4', 6], [13, 'br-lan', 6]] as [$index, $name, $type]) {
            array_push($lines, $c['type'].".$index $type", $c['status'].".$index 1", $c['if_name'].".$index x:".bin2hex($name));
        }
        array_push($lines, $c['ip_if'].'.192.168.1.1 13', $c['ip_if'].'.192.168.2.2 4',
            $c['ip_route'].'.0.0.0.0.0.0.0.0.0.192.168.2.1 4', $c['ip_route'].'.192.168.1.0.255.255.255.0.0.0.0.0.0 13',
            $c['arp_mac'].'.4.192.168.2.1 x:e0d3627862e5', $c['arp_mac'].'.13.192.168.1.5 x:aabbccddeeff');

        return implode("\n", $lines);
    }

    public function test_the_way_out_of_a_router_is_its_default_route_with_the_mac_of_the_next_hop(): void
    {
        $this->assertSame(['index' => 4, 'interface' => 'eth2', 'address' => '192.168.2.2', 'via' => '192.168.2.1', 'mac' => 'E0:D3:62:78:62:E5'], SwitchService::uplink($this->turrisBody()));
        // No default route (or an agent that does not read the routes): nothing in front.
        $c = SwitchService::SNMP_COLUMNS;
        $this->assertNull(SwitchService::uplink($c['type'].'.1 6'."\n".$c['ip_route'].'.192.168.1.0.255.255.255.0.0.0.0.0.0 13'));
        // The routes and the ARP table are asked of an agent that walks more than 16 columns only.
        $old = $this->relay('1.40.2');
        $new = $this->relay('1.41.0', 'relay-new');
        $this->assertLessThanOrEqual(16, count(SwitchService::snmpColumns($old)));
        $this->assertArrayNotHasKey('ip_route', SwitchService::snmpColumns($old));
        $this->assertArrayHasKey('ip_route', SwitchService::snmpColumns($new));
        $this->assertArrayHasKey('arp_mac', SwitchService::snmpColumns($new));
    }

    public function test_the_ports_are_labelled_as_on_the_device_lan0_is_0_and_the_port_the_router_leaves_by_is_wan(): void
    {
        Cache::flush();
        $this->assertSame(['0', '4', 'WAN', 'WAN', '4', '3', '3', '1'], [
            SwitchService::portLabel('lan0', 5), SwitchService::portLabel('lan4', 9), SwitchService::portLabel('eth2', 4, true), SwitchService::portLabel('wan', 8),
            SwitchService::portLabel('eth2', 4), SwitchService::portLabel(null, 3), SwitchService::portLabel('Port 3', 3), SwitchService::portLabel('GigabitEthernet0/1', 1),
        ]);

        $relay = $this->relay('1.41.0');
        $turris = new Device;
        $turris->forceFill(['kind' => 'ping', 'name' => 'Turris', 'os' => '', 'token' => hash('sha256', 'turris'), 'ping_address' => '192.168.1.1', 'ping_prefix' => 24,
            'switch_type' => 'snmp', 'switch_password' => SwitchService::storePassword('public')])->save();
        SwitchService::record($relay, [['id' => $turris->id, 'status' => 200, 'body' => $this->turrisBody(), 'error' => null, 'version' => 1]]);

        $ports = collect(SwitchService::ports($turris->fresh()))->keyBy('port');
        // The ifIndex stays the key of a port; the label is what is written on the device (WAN, then LAN0 to LAN4).
        $this->assertSame(['WAN', '0', '1', '2', '3', '4'], $ports->pluck('label')->values()->all());
        $this->assertSame([4, 5, 6, 7, 8, 9], $ports->keys()->all());
        $this->assertSame('0', SwitchService::labelOf($turris->fresh(), 5));
        // A switch without names (TP-Link): the number.
        $this->assertSame('3', SwitchService::labelOf($this->switchDevice(true, 'tp'), 3));
    }

    public function test_a_router_whose_next_hop_is_another_gateway_hangs_under_it_by_what_it_reads(): void
    {
        Cache::flush();
        $lan = $this->relay('1.41.0');
        $data = json_decode(json_encode($lan->data), true);
        $data['machine']['Networks'][0]['Gateway'] = '192.168.1.1';
        $data['machine']['Networks'][0]['GatewayMac'] = 'AA-BB-CC-00-00-01';
        $lan->forceFill(['data' => json_encode($data)])->saveQuietly();
        $second = $this->relay('1.41.0', 'relay2');
        $data = json_decode(json_encode($second->data), true);
        $data['machine']['Networks'][0] = ['Name' => 'eth1', 'Type' => 'lan', 'Connected' => true, 'Status' => 'Up', 'Mac' => 'AA-BB-CC-DD-EE-02', 'IPAddresses' => ['192.168.2.5'],
            'Addresses' => [['Address' => '192.168.2.5', 'PrefixLength' => 24]], 'Gateway' => '192.168.2.1', 'GatewayMac' => 'E0-D3-62-78-62-E5'];
        $second->forceFill(['data' => json_encode($data)])->saveQuietly();
        $turris = new Device;
        $turris->forceFill(['kind' => 'ping', 'name' => 'Turris', 'os' => '', 'token' => hash('sha256', 'turris'), 'ping_address' => '192.168.1.1', 'ping_prefix' => 24,
            'switch_type' => 'snmp', 'switch_password' => SwitchService::storePassword('public')])->save();
        $archer = new Device;
        $archer->forceFill(['kind' => 'ping', 'name' => 'Archer', 'os' => '', 'token' => hash('sha256', 'archer'), 'ping_address' => '192.168.2.1', 'ping_prefix' => 24, 'ping_mac' => 'E0:D3:62:78:62:E5'])->save();
        SwitchService::record($lan, [['id' => $turris->id, 'status' => 200, 'body' => $this->turrisBody(), 'error' => null, 'version' => 1]]);

        $map = \App\Support\NetworkMap::build();
        $nodes = collect($map['nodes']);
        $router = $nodes->first(fn (array $node) => $node['kind'] === 'gateway' && $node['label'] === 'Turris');
        $modem = $nodes->first(fn (array $node) => $node['kind'] === 'gateway' && $node['label'] === 'Archer');
        $edges = collect($map['edges']);
        $this->assertTrue($edges->contains(fn (array $edge) => $edge['from'] === $modem['id'] && $edge['to'] === $router['id']));
        $this->assertFalse($edges->contains(fn (array $edge) => str_starts_with($edge['from'], 'site:') && $edge['to'] === $router['id']));
        $this->assertStringContainsString('eth2', (string) $router['title']);
        // The interface with the address is a port of the router: the WAN.
        $this->assertContains('eth2', array_column($router['switch']['ports'], 'name'));
    }

    public function test_an_interface_switched_off_later_is_not_shown_any_more_and_the_names_are_in_the_card(): void
    {
        Cache::flush();
        $switch = $this->snmpSwitch();
        $relay = $this->relay('1.39.0');
        $read = fn () => SwitchService::record($relay, [['id' => $switch->id, 'status' => 200, 'body' => $this->routerBody(), 'error' => null, 'version' => 1]]);

        $this->assertSame(1, $read());
        $this->assertSame(['lan0', 'lan1', 'lan2', 'lan3', 'lan4', 'wan'], array_column(SwitchService::ports($switch->fresh()), 'name'));
        $this->assertSame(6.0, $switch->fresh()->latestValue('switch.ports.up'));
        // The window knows all the interfaces and which is a port.
        $this->assertCount(11, SwitchService::interfaces($switch->fresh()));

        // lan4 is switched off and eth0 on: the values of lan4 stay as history, it is not shown.
        $switch->forceFill(['switch_hidden' => 'lan4', 'switch_shown' => 'eth0'])->save();
        $this->assertSame(1, $read());
        $this->assertSame(['eth0', 'lan0', 'lan1', 'lan2', 'lan3', 'wan'], array_column(SwitchService::ports($switch->fresh()), 'name'));
        $card = SwitchService::mapCard($switch->fresh(), collect());
        $this->assertStringContainsString('(eth0)', $card['ports'][0]['heading']);
        $this->assertStringContainsString('eth0', $card['ports'][0]['title']);
    }

    public function test_the_interfaces_are_ticked_in_the_snmp_window_against_their_defaults(): void
    {
        Cache::flush();
        $this->actingAs(User::factory()->create());
        $switch = $this->snmpSwitch();
        SwitchService::record($this->relay('1.39.0'), [['id' => $switch->id, 'status' => 200, 'body' => $this->routerBody(), 'error' => null, 'version' => 1]]);

        $window = Livewire::test(\App\Livewire\SnmpSettings::class, ['deviceId' => $switch->id])->assertSet('include', ['lan0', 'lan1', 'lan2', 'lan3', 'lan4', 'wan']);
        // br-lan on, lan1 off.
        $window->set('include', ['lan0', 'lan2', 'lan3', 'lan4', 'wan', 'br-lan'])->call('save')->assertHasNoErrors();

        $fresh = $switch->fresh();
        $this->assertSame(['lan1', 'br-lan'], [$fresh->switch_hidden, $fresh->switch_shown]);
        // Ticked as by default again: nothing is kept.
        Livewire::test(\App\Livewire\SnmpSettings::class, ['deviceId' => $switch->id])->set('include', ['lan0', 'lan1', 'lan2', 'lan3', 'lan4', 'wan'])->call('save');
        $this->assertTrue(blank($switch->fresh()->switch_hidden) && blank($switch->fresh()->switch_shown));
    }

    public function test_an_snmp_switch_gets_the_columns_and_the_community_for_its_own_key_only(): void
    {
        $switch = $this->snmpSwitch();
        $relay = $this->relay('1.39.0');

        $this->assertTrue(SwitchService::enabled($switch));
        $probe = SwitchService::probe($switch, $relay);

        $this->assertSame(161, $probe['port']);
        $this->assertArrayNotHasKey('steps', $probe);
        // The 1.39.0 agent walks 16 columns: the ones of the way out are for agents from 1.41.0 (SNMP_ROUTE_VERSION).
        $this->assertSame(array_values(SwitchService::snmpColumns($relay)), $probe['snmp']['columns']);
        $this->assertCount(16, $probe['snmp']['columns']);
        $this->assertSame(count(SwitchService::SNMP_COLUMNS), count(SwitchService::snmpColumns($this->relay('1.41.0', 'route'))));
        $this->assertStringNotContainsString('public', json_encode($probe));
        $this->assertTrue(openssl_private_decrypt(base64_decode($probe['snmp']['secret']), $plain, $this->deviceKey(), OPENSSL_PKCS1_OAEP_PADDING));
        $this->assertSame(['community' => 'public'], json_decode($plain, true));
        // An agent that has HTTP probes only (1.38.0 and older) cannot.
        $this->assertNull(SwitchService::probe($switch, $this->relay('1.38.0', 'http-only')));
        // No version known yet: the agent tries v2c, then v1.
        $this->assertArrayNotHasKey('version', $probe['snmp']);
    }

    public function test_the_snmp_ports_the_agent_read_are_stored(): void
    {
        $switch = $this->snmpSwitch();
        $relay = $this->relay('1.39.0');

        $taken = SwitchService::record($relay, [['id' => $switch->id, 'status' => 200, 'body' => $this->snmpAnswer(), 'error' => null]]);

        $this->assertSame(1, $taken);
        $ports = SwitchService::ports($switch);
        $this->assertSame([1, 2, 3, 5], array_column($ports, 'port'));
        $this->assertSame([6, 0, 5], array_slice(array_column($ports, 'link'), 0, 3));
        $this->assertSame(3.0, $switch->latestValue('switch.ports.up'));
        // No answer: nothing is stored.
        $this->assertSame(0, SwitchService::record($relay, [['id' => $switch->id, 'status' => 0, 'body' => null, 'error' => 'timeout']]));
    }

    public function test_what_the_device_says_and_the_version_that_answered_are_remembered(): void
    {
        Cache::flush();
        $switch = $this->snmpSwitch();
        $relay = $this->relay('1.39.0');
        $c = SwitchService::SNMP_COLUMNS;
        $body = $this->snmpAnswer()."\n".$c['sys_name'].'.0 x:'.bin2hex('sw-office')."\n".$c['sys_descr'].'.0 x:'.bin2hex("Managed switch\x00 24 ports");

        $this->assertSame(['name' => 'sw-office', 'descr' => 'Managed switch 24 ports'], SwitchService::system($body));
        $this->assertSame(['name' => null, 'descr' => null], SwitchService::system($this->snmpAnswer()));

        // The device answers SNMP v1 only: the version is remembered and the agent tries it first next time.
        SwitchService::record($relay, [['id' => $switch->id, 'status' => 200, 'body' => $body, 'error' => null, 'version' => 0]]);

        $this->assertSame(['sw-office', 'Managed switch 24 ports', '1'], array_values(SwitchService::info($switch)));
        $this->assertSame(0, SwitchService::probe($switch, $relay)['snmp']['version']);
        // Not a version of SNMP: not remembered.
        SwitchService::record($relay, [['id' => $switch->id, 'status' => 200, 'body' => $body, 'error' => null, 'version' => 7]]);
        $this->assertSame(0, SwitchService::probe($switch, $relay)['snmp']['version']);
    }

    public function test_a_device_that_has_no_ethernet_port_still_tells_what_it_is(): void
    {
        Cache::flush();
        $switch = $this->snmpSwitch();
        $c = SwitchService::SNMP_COLUMNS;

        $taken = SwitchService::record($this->relay('1.39.0'), [['id' => $switch->id, 'status' => 200, 'body' => $c['sys_name'].'.0 x:'.bin2hex('ups'), 'error' => null, 'version' => 1]]);

        $this->assertSame(0, $taken);
        $this->assertSame('ups', SwitchService::info($switch)['name']);
        $this->assertNull(SwitchService::ports($switch));
    }

    public function test_the_snmp_community_alone_makes_a_device_an_snmp_device(): void
    {
        $this->actingAs(User::factory()->create());
        $nas = $this->pingDevice('nas', '00:11:22:33:44:55');

        Livewire::test(\App\Livewire\SnmpSettings::class, ['deviceId' => $nas->id])->assertSet('community', '')->set('community', 'public')->call('save')->assertHasNoErrors();

        $fresh = $nas->fresh();
        $this->assertSame('snmp', $fresh->switch_type);
        $this->assertTrue(blank($fresh->switch_user));
        $this->assertNotSame('public', $fresh->switch_password);
        $this->assertSame('public', SwitchService::password($fresh));
        $this->assertTrue(SwitchService::enabled($fresh));
        $stored = $fresh->switch_password;
        // Shown again; saved as it is, it is not encrypted again; a new one is stored.
        Livewire::test(\App\Livewire\SnmpSettings::class, ['deviceId' => $nas->id])->assertSet('community', 'public')->call('save');
        $this->assertSame($stored, $nas->fresh()->switch_password);
        Livewire::test(\App\Livewire\SnmpSettings::class, ['deviceId' => $nas->id])->set('community', 'private')->call('save');
        $this->assertSame('private', SwitchService::password($nas->fresh()));
        // The Ping settings leave it alone.
        Livewire::test(\App\Livewire\PingSettings::class, ['deviceId' => $nas->id])->call('save')->assertHasNoErrors();
        $this->assertTrue(SwitchService::enabled($nas->fresh()));
        // Empty: off, the device stays. A community that is not one is refused.
        Livewire::test(\App\Livewire\SnmpSettings::class, ['deviceId' => $nas->id])->set('community', "bad\ncommunity")->call('save')->assertHasErrors('community');
        Livewire::test(\App\Livewire\SnmpSettings::class, ['deviceId' => $nas->id])->set('community', '')->call('save')->assertHasNoErrors();
        $this->assertFalse(SwitchService::enabled($nas->fresh()));
        $this->assertNotNull(Device::find($nas->id));
    }

    public function test_snmp_and_the_tplink_login_replace_each_other_and_empty_does_not_touch_the_other(): void
    {
        $this->actingAs(User::factory()->create());
        $archer = $this->pingDevice('archer', '50:C7:BF:AA:BB:CC');
        $archer->forceFill(['switch_type' => 'tplink', 'switch_user' => 'admin', 'switch_password' => SwitchService::storePassword('s3cret')])->save();

        // An empty community does not switch the TP-Link reading off.
        Livewire::test(\App\Livewire\SnmpSettings::class, ['deviceId' => $archer->id])->set('community', '')->call('save');
        $this->assertSame('tplink', $archer->fresh()->switch_type);
        Livewire::test(\App\Livewire\SnmpSettings::class, ['deviceId' => $archer->id])->set('community', 'public')->call('save');
        $this->assertSame('snmp', $archer->fresh()->switch_type);
        // The empty user name of the TP-Link window does not switch SNMP off.
        Livewire::test(\App\Livewire\TplinkSettings::class, ['deviceId' => $archer->id])->set('user', '')->call('save');
        $this->assertSame('snmp', $archer->fresh()->switch_type);
    }

    private function pingDevice(string $name, string $mac): Device
    {
        $device = new Device;
        $device->forceFill(['kind' => 'ping', 'name' => $name, 'os' => '', 'token' => hash('sha256', $name), 'ping_address' => '192.168.1.'.(20 + strlen($name)), 'ping_prefix' => 24, 'ping_mac' => $mac]);
        $device->save();

        return $device->fresh();
    }

    /** The interface table of snmpAnswer() with a MAC table: 2 MAC addresses on port 1 (a trunk), 1 on port 3, one on the VLAN table too. */
    private function snmpAnswerWithMacs(): string
    {
        $c = SwitchService::SNMP_COLUMNS;

        return $this->snmpAnswer()."\n".implode("\n", [
            $c['bridge_port'].'.1 1', $c['bridge_port'].'.2 2', $c['bridge_port'].'.3 3',
            $c['fdb'].'.0.17.34.51.68.85 3',
            $c['fdb_vlan'].'.10.0.17.34.51.68.85 3',
            $c['fdb'].'.0.17.34.51.68.86 1', $c['fdb'].'.0.17.34.51.68.87 1',
            // The broadcast address and the entry of the switch itself (port 0) are no device.
            $c['fdb'].'.255.255.255.255.255.255 1', $c['fdb'].'.0.17.34.51.68.88 0',
        ]);
    }

    public function test_a_device_is_plugged_into_the_port_where_its_mac_is_learned(): void
    {
        Cache::flush();
        $switch = $this->snmpSwitch();
        $relay = $this->relay('1.39.0');
        $nas = $this->pingDevice('nas', '00:11:22:33:44:55');
        $byHand = $this->pingDevice('printer', '00:11:22:33:44:56');
        $byHand->forceFill(['switch_id' => $switch->id, 'switch_port' => 2])->save();

        $body = $this->snmpAnswerWithMacs();
        SwitchService::record($relay, [['id' => $switch->id, 'status' => 200, 'body' => $body, 'error' => null]]);

        $this->assertSame([3, 'auto'], [$nas->fresh()->switch_port, $nas->fresh()->switch_auto]);
        $this->assertSame($switch->id, $nas->fresh()->switch_id);
        // Set by hand: the table does not move it.
        $this->assertSame(2, $byHand->fresh()->switch_port);
        $this->assertNull($byHand->fresh()->switch_auto);

        // Taken off the port by hand: not paired again, even when the table changes.
        SwitchService::unplug($nas->fresh());
        $this->assertSame('off', $nas->fresh()->switch_auto);
        SwitchService::pair($switch, [3 => ['00:11:22:33:44:55', '00:11:22:33:44:77']]);
        $this->assertNull($nas->fresh()->switch_id);
    }

    public function test_a_trunk_with_many_mac_addresses_is_not_a_place_of_a_device(): void
    {
        Cache::flush();
        $switch = $this->snmpSwitch();
        $nas = $this->pingDevice('nas', '00:11:22:33:44:55');
        $macs = array_map(fn (int $i) => sprintf('00:11:22:33:55:%02X', $i), range(1, 20));

        SwitchService::pair($switch, [1 => ['00:11:22:33:44:55', ...$macs]]);

        $this->assertNull($nas->fresh()->switch_id);
    }

    private function printer(): Device
    {
        $device = new Device;
        $device->forceFill(['kind' => 'ping', 'name' => 'printer', 'os' => '', 'token' => hash('sha256', 'printer'), 'ping_address' => '192.168.1.50', 'ping_prefix' => 24])->save();

        return $device->fresh();
    }

    public function test_devices_are_plugged_into_a_port_of_the_switch_and_the_map_shows_it(): void
    {
        $switch = $this->switchDevice();
        $printer = $this->printer();
        $relay = $this->relay();
        SwitchService::record($relay, [['id' => $switch->id, 'status' => 200, 'body' => self::PAGE, 'error' => null]]);

        // The devices of its network without a port (not the switch itself).
        $ids = array_column(SwitchService::candidates($switch, 3), 'id');
        $this->assertContains($printer->id, $ids);
        $this->assertNotContains($switch->id, $ids);

        $this->assertSame(1, SwitchService::assign($switch, 3, [$printer->id]));
        $this->assertSame([$switch->id, 3], [$printer->fresh()->switch_id, $printer->fresh()->switch_port]);
        // Plugged in: not a candidate of another port, but of its own.
        $this->assertNotContains($printer->id, array_column(SwitchService::candidates($switch, 4), 'id'));
        $this->assertSame([true], array_column(array_filter(SwitchService::candidates($switch, 3), fn (array $row) => $row['id'] === $printer->id), 'selected'));

        $nodes = collect(\App\Support\NetworkMap::build()['nodes'])->keyBy('id');
        $card = $nodes['device:'.$switch->id]['switch'];
        $this->assertCount(5, $card['ports']);
        $this->assertSame([$printer->displayName], array_column(collect($card['ports'])->firstWhere('port', 3)['devices'], 'name'));
        $this->assertContains('port 3', $nodes['device:'.$printer->id]['badges']);

        // Not selected any more: free again. A deleted switch frees its devices too.
        $this->assertSame(1, SwitchService::assign($switch, 3, []));
        $this->assertNull($printer->fresh()->switch_port);
        SwitchService::assign($switch, 5, [$printer->id]);
        $switch->delete();
        $this->assertNull($printer->fresh()->switch_id);
    }

    public function test_the_modal_of_a_port_saves_the_devices_ticked(): void
    {
        $this->actingAs(User::factory()->create());
        $switch = $this->switchDevice();
        $printer = $this->printer();
        $this->relay();

        Livewire::test(\App\Livewire\Networks\SwitchPort::class, ['deviceId' => $switch->id, 'port' => 2])
            ->assertSee('printer')
            ->set('selected', [$printer->id])
            ->call('save')
            ->assertDispatched('closeModal');

        $this->assertSame([$switch->id, 2], [$printer->fresh()->switch_id, $printer->fresh()->switch_port]);
    }

    public function test_a_device_plugged_into_a_port_without_a_link_gets_an_alert(): void
    {
        $switch = $this->switchDevice();
        $printer = $this->printer();
        $relay = $this->relay();
        // The ports 2, 4 and 5 have no link (PAGE).
        SwitchService::record($relay, [['id' => $switch->id, 'status' => 200, 'body' => self::PAGE, 'error' => null]]);
        $switch->forceFill(['last_seen_at' => now()])->saveQuietly();
        SwitchService::assign($switch, 2, [$printer->id]);

        // It still answers: the cable is somewhere else, the port can be removed.
        $printer->forceFill(['last_seen_at' => now()])->saveQuietly();
        $alert = collect(\App\Support\SmartAlerts::for($printer->fresh()))->firstWhere('key', 'switch_port');
        $this->assertSame('unplugPort', $alert['action']['command']);
        $this->assertStringContainsString('still answers', $alert['message']);

        // It does not: the port is the reason, nothing to do.
        $printer->forceFill(['last_seen_at' => now()->subHour()])->saveQuietly();
        $alert = collect(\App\Support\SmartAlerts::for($printer->fresh()))->firstWhere('key', 'switch_port');
        $this->assertNull($alert['action']);
        $this->assertStringContainsString('check the cable', $alert['message']);

        // A port with a link: no alert. A switch that does not answer says nothing about its ports.
        SwitchService::assign($switch, 2, []);
        SwitchService::assign($switch, 1, [$printer->id]);
        $this->assertNull(collect(\App\Support\SmartAlerts::for($printer->fresh()))->firstWhere('key', 'switch_port'));
        SwitchService::assign($switch, 1, []);
        SwitchService::assign($switch, 2, [$printer->id]);
        $switch->forceFill(['last_seen_at' => now()->subHour()])->saveQuietly();
        $this->assertNull(collect(\App\Support\SmartAlerts::for($printer->fresh()))->firstWhere('key', 'switch_port'));
        $switch->forceFill(['last_seen_at' => now()])->saveQuietly();

        // Remove the port (the action of the alert).
        $printer->forceFill(['last_seen_at' => now()])->saveQuietly();
        $this->assertNull(\App\Support\SmartAlerts::run($printer->fresh(), 'switch_port'));
        $this->assertNull($printer->fresh()->switch_id);
    }

    public function test_a_router_that_is_the_gateway_is_one_node_with_its_port(): void
    {
        $switch = $this->switchDevice();
        $relay = $this->relay();
        SwitchService::record($relay, [['id' => $switch->id, 'status' => 200, 'body' => self::PAGE, 'error' => null]]);
        // The router is added as a ping-only device at the address its LAN reports as the gateway (the agent's interface).
        $data = json_decode(json_encode($relay->data), true);
        $data['machine']['Networks'][0]['Gateway'] = '192.168.1.1';
        $data['machine']['Networks'][0]['GatewayMac'] = 'AA-BB-CC-00-00-01';
        $relay->forceFill(['data' => json_encode($data)])->saveQuietly();
        $router = new Device;
        $router->forceFill(['kind' => 'ping', 'name' => 'Turris', 'os' => '', 'token' => hash('sha256', 'turris'), 'ping_address' => '192.168.1.1', 'ping_prefix' => 24])->save();
        SwitchService::assign($switch, 3, [$router->id]);

        $map = \App\Support\NetworkMap::build();
        $nodes = collect($map['nodes'])->keyBy('id');

        // One node for the router, the gateway, with its port: not a second one among the devices.
        $this->assertFalse($nodes->has('device:'.$router->id));
        $gateway = $nodes->first(fn (array $node) => $node['kind'] === 'gateway');
        $this->assertSame('Turris', $gateway['label']);
        $this->assertContains('port 3', $gateway['badges']);
        $this->assertStringContainsString('Plugged into', (string) $gateway['title']);
    }

    public function test_a_router_that_is_the_gateway_and_is_read_over_snmp_has_its_ports_on_the_gateway(): void
    {
        Cache::flush();
        $relay = $this->relay('1.39.0');
        $data = json_decode(json_encode($relay->data), true);
        $data['machine']['Networks'][0]['Gateway'] = '192.168.1.1';
        $data['machine']['Networks'][0]['GatewayMac'] = 'AA-BB-CC-00-00-01';
        $relay->forceFill(['data' => json_encode($data)])->saveQuietly();
        $router = new Device;
        $router->forceFill(['kind' => 'ping', 'name' => 'Turris', 'os' => '', 'token' => hash('sha256', 'turris'), 'ping_address' => '192.168.1.1', 'ping_prefix' => 24,
            'switch_type' => 'snmp', 'switch_password' => SwitchService::storePassword('public')])->save();
        SwitchService::record($relay, [['id' => $router->id, 'status' => 200, 'body' => $this->snmpAnswer(), 'error' => null, 'version' => 1]]);

        $nodes = collect(\App\Support\NetworkMap::build()['nodes'])->keyBy('id');

        // Still one node (the gateway), now with the ports: the same card as of a switch among the devices.
        $this->assertFalse($nodes->has('device:'.$router->id));
        $gateway = $nodes->first(fn (array $node) => $node['kind'] === 'gateway');
        $this->assertSame('Turris', $gateway['label']);
        $this->assertSame($router->id, $gateway['switch']['id']);
        $this->assertSame([1, 2, 3, 5], array_column($gateway['switch']['ports'], 'port'));
        $this->assertSame([6, 0, 5, 5], array_column($gateway['switch']['ports'], 'link'));
    }

    public function test_ports_set_by_hand_show_on_the_card_without_a_link_and_devices_are_plugged_into_them(): void
    {
        $this->actingAs(User::factory()->create());
        $modem = $this->switchDevice(false, 'modem');
        $printer = $this->printer();
        $this->assertFalse(SwitchService::enabled($modem));

        Livewire::test(\App\Livewire\ManualPorts::class, ['deviceId' => $modem->id])
            ->set('ports', '100')
            ->call('save')
            ->assertHasErrors('ports')
            ->set('ports', '4')
            ->call('save')
            ->assertDispatched('closeModal');

        $modem = $modem->fresh();
        $this->assertTrue(SwitchService::enabled($modem));
        $this->assertFalse(SwitchService::reads($modem));
        $this->assertSame([1, 2, 3, 4], array_column(SwitchService::ports($modem), 'port'));
        $this->assertSame([SwitchService::MANUAL_LINK], array_unique(array_column(SwitchService::ports($modem), 'link')));
        // Nothing to read: no request for an agent.
        $relay = $this->relay();
        $this->assertNull(SwitchService::probe($modem, $relay));

        // The devices are plugged into them by hand, and the card of the map has them.
        SwitchService::assign($modem, 2, [$printer->id]);
        $card = collect(\App\Support\NetworkMap::build()['nodes'])->keyBy('id')['device:'.$modem->id]['switch'];
        $this->assertCount(4, $card['ports']);
        $this->assertSame('Not read', collect($card['ports'])->firstWhere('port', 2)['link_name']);
        $this->assertSame([$printer->displayName], array_column(collect($card['ports'])->firstWhere('port', 2)['devices'], 'name'));

        // Fewer ports: the device on a port that is gone is taken off it. Empty: no ports.
        SwitchService::setPorts($modem, 1);
        $this->assertNull($printer->fresh()->switch_id);
        SwitchService::setPorts($modem, null);
        $this->assertFalse(SwitchService::enabled($modem->fresh()));
    }

    public function test_the_ports_of_a_device_that_is_read_cannot_be_set_by_hand_and_the_reading_wins(): void
    {
        $this->actingAs(User::factory()->create());
        $switch = $this->switchDevice();
        $switch->forceFill(['switch_ports' => 8])->save();

        $this->assertSame(0, SwitchService::manualPorts($switch->fresh()));
        $this->assertNull(SwitchService::ports($switch->fresh()));
        Livewire::test(\App\Livewire\ManualPorts::class, ['deviceId' => $switch->id])->assertSee('cannot be set by hand');
    }

    public function test_a_router_of_another_network_of_the_site_can_be_plugged_into_a_port(): void
    {
        $switch = $this->switchDevice();
        $relay = $this->relay();
        SwitchService::record($relay, [['id' => $switch->id, 'status' => 200, 'body' => self::PAGE, 'error' => null]]);
        // The modem is the gateway of another network (192.168.2.0/24) the agent of that network reports; its address is not in the network of the switch.
        $second = $this->relay('1.37.0', 'relay2');
        $data = json_decode(json_encode($second->data), true);
        $data['machine']['Networks'][0] = ['Name' => 'eth1', 'Type' => 'lan', 'Connected' => true, 'Status' => 'Up', 'Mac' => 'AA-BB-CC-DD-EE-02', 'IPAddresses' => ['192.168.2.5'],
            'Addresses' => [['Address' => '192.168.2.5', 'PrefixLength' => 24]], 'Gateway' => '192.168.2.1', 'GatewayMac' => 'AA-BB-CC-00-00-02'];
        $second->forceFill(['data' => json_encode($data)])->saveQuietly();
        $modem = new Device;
        $modem->forceFill(['kind' => 'ping', 'name' => 'Archer', 'os' => '', 'token' => hash('sha256', 'archer'), 'ping_address' => '192.168.2.1', 'ping_prefix' => 24])->save();

        $this->assertContains($modem->id, array_column(SwitchService::candidates($switch, 3), 'id'));
        $this->assertSame(1, SwitchService::assign($switch, 3, [$modem->id]));

        // The gateway node has the cable: its port on the switch card (network-map.js draws it).
        $nodes = collect(\App\Support\NetworkMap::build()['nodes']);
        $gateway = $nodes->first(fn (array $node) => $node['kind'] === 'gateway' && $node['label'] === 'Archer');
        $this->assertSame(['switch' => 'device:'.$switch->id, 'port' => 3], $gateway['plug']);
    }

    public function test_a_router_plugged_into_the_port_of_a_modem_hangs_under_it_not_under_the_public_address(): void
    {
        $lan = $this->relay();
        $data = json_decode(json_encode($lan->data), true);
        $data['machine']['Networks'][0]['Gateway'] = '192.168.1.1';
        $data['machine']['Networks'][0]['GatewayMac'] = 'AA-BB-CC-00-00-01';
        $lan->forceFill(['data' => json_encode($data)])->saveQuietly();
        $second = $this->relay('1.37.0', 'relay2');
        $data = json_decode(json_encode($second->data), true);
        $data['machine']['Networks'][0] = ['Name' => 'eth1', 'Type' => 'lan', 'Connected' => true, 'Status' => 'Up', 'Mac' => 'AA-BB-CC-DD-EE-02', 'IPAddresses' => ['192.168.2.5'],
            'Addresses' => [['Address' => '192.168.2.5', 'PrefixLength' => 24]], 'Gateway' => '192.168.2.1', 'GatewayMac' => 'AA-BB-CC-00-00-02'];
        $second->forceFill(['data' => json_encode($data)])->saveQuietly();
        $turris = new Device;
        $turris->forceFill(['kind' => 'ping', 'name' => 'Turris', 'os' => '', 'token' => hash('sha256', 'turris'), 'ping_address' => '192.168.1.1', 'ping_prefix' => 24])->save();
        $archer = new Device;
        $archer->forceFill(['kind' => 'ping', 'name' => 'Archer', 'os' => '', 'token' => hash('sha256', 'archer'), 'ping_address' => '192.168.2.1', 'ping_prefix' => 24, 'switch_ports' => 4])->save();

        // Turris is the router of the LAN, plugged into a port of the modem: the WAN of Turris.
        $this->assertContains($turris->id, array_column(SwitchService::candidates($archer->fresh(), 1), 'id'));
        SwitchService::assign($archer->fresh(), 1, [$turris->id]);

        $map = \App\Support\NetworkMap::build();
        $nodes = collect($map['nodes']);
        $modemNode = $nodes->first(fn (array $node) => $node['kind'] === 'gateway' && $node['label'] === 'Archer');
        $routerNode = $nodes->first(fn (array $node) => $node['kind'] === 'gateway' && $node['label'] === 'Turris');
        $edges = collect($map['edges']);
        // The router has its modem for the way out, not a link of its own from the public address.
        $this->assertTrue($edges->contains(fn (array $edge) => $edge['from'] === $modemNode['id'] && $edge['to'] === $routerNode['id']));
        $this->assertFalse($edges->contains(fn (array $edge) => str_starts_with($edge['from'], 'site:') && $edge['to'] === $routerNode['id']));
        $this->assertSame(['switch' => $modemNode['id'], 'port' => 1], $routerNode['plug']);
    }

    public function test_a_modem_that_is_a_plain_device_with_ports_becomes_the_gateway_the_router_hangs_under(): void
    {
        $lan = $this->relay();
        $data = json_decode(json_encode($lan->data), true);
        $data['machine']['Networks'][0]['Gateway'] = '192.168.1.1';
        $data['machine']['Networks'][0]['GatewayMac'] = 'AA-BB-CC-00-00-01';
        $lan->forceFill(['data' => json_encode($data)])->saveQuietly();
        $turris = new Device;
        $turris->forceFill(['kind' => 'ping', 'name' => 'Turris', 'os' => '', 'token' => hash('sha256', 'turris'), 'ping_address' => '192.168.1.1', 'ping_prefix' => 24])->save();
        // No agent in the network of the modem: it is a device of a network of its own (192.168.2.0/24), not the gateway of one.
        $archer = new Device;
        $archer->forceFill(['kind' => 'ping', 'name' => 'Archer', 'os' => '', 'token' => hash('sha256', 'archer'), 'ping_address' => '192.168.2.1', 'ping_prefix' => 24, 'switch_ports' => 5])->save();

        SwitchService::assign($archer->fresh(), 1, [$turris->id]);

        $map = \App\Support\NetworkMap::build();
        $nodes = collect($map['nodes'])->keyBy('id');
        $edges = collect($map['edges']);
        $modem = $nodes->first(fn (array $node) => $node['kind'] === 'gateway' && $node['label'] === 'Archer');
        $router = $nodes->first(fn (array $node) => $node['kind'] === 'gateway' && $node['label'] === 'Turris');
        $this->assertNotNull($modem, 'the modem is a gateway');
        $this->assertFalse($nodes->has('device:'.$archer->id));
        // Its ports are the card of the gateway, the router is plugged into the first one and hangs under it, not under the public address.
        $this->assertSame([1, 2, 3, 4, 5], array_column($modem['switch']['ports'], 'port'));
        $this->assertSame(['switch' => $modem['id'], 'port' => 1], $router['plug']);
        $this->assertTrue($edges->contains(fn (array $edge) => $edge['from'] === $modem['id'] && $edge['to'] === $router['id']));
        $this->assertFalse($edges->contains(fn (array $edge) => str_starts_with($edge['from'], 'site:') && $edge['to'] === $router['id']));
        // The network of one device is gone with its device.
        $this->assertFalse($edges->contains(fn (array $edge) => $edge['to'] === 'device:'.$archer->id));
    }

    public function test_the_port_of_the_device_the_cable_goes_into_is_optional_and_is_forgotten_with_the_cable(): void
    {
        $switch = $this->switchDevice();
        $printer = $this->printer();
        $this->relay();

        // Not said: none.
        SwitchService::assign($switch, 3, [$printer->id]);
        $this->assertNull($printer->fresh()->switch_remote_port);
        // Said (a number from 1 to 64): kept, and the choice of the port shows it.
        $this->assertSame(1, SwitchService::assign($switch, 3, [$printer->id], [$printer->id => '2']));
        $this->assertSame(2, $printer->fresh()->switch_remote_port);
        $this->assertSame([2], array_column(array_filter(SwitchService::candidates($switch, 3), fn (array $row) => $row['id'] === $printer->id), 'remote'));
        // The same again changes nothing; out of range is not said.
        $this->assertSame(0, SwitchService::assign($switch, 3, [$printer->id], [$printer->id => 2]));
        $this->assertSame(1, SwitchService::assign($switch, 3, [$printer->id], [$printer->id => 99]));
        $this->assertNull($printer->fresh()->switch_remote_port);
        // Taken off the port: no port of its own either.
        SwitchService::assign($switch, 3, [$printer->id], [$printer->id => 4]);
        SwitchService::assign($switch, 3, []);
        $this->assertNull($printer->fresh()->switch_remote_port);
        $this->assertNull($printer->fresh()->switch_id);
    }

    public function test_the_port_of_the_device_is_clicked_in_the_dialog_among_the_ports_it_has(): void
    {
        $this->actingAs(User::factory()->create());
        $switch = $this->switchDevice();
        $this->relay();
        // A device with ports of its own (set by hand), one without (an agent or a printer has none).
        $modem = new Device;
        $modem->forceFill(['kind' => 'ping', 'name' => 'modem', 'os' => '', 'token' => hash('sha256', 'modem'), 'ping_address' => '192.168.1.60', 'ping_prefix' => 24, 'switch_ports' => 4])->save();
        $printer = $this->printer();

        $rows = collect(SwitchService::candidates($switch, 2))->keyBy('id');
        $this->assertSame([1, 2, 3, 4], array_column($rows[$modem->id]['ports'], 'port'));
        $this->assertSame([], $rows[$printer->id]['ports']);

        $component = Livewire::test(\App\Livewire\Networks\SwitchPort::class, ['deviceId' => $switch->id, 'port' => 2])
            ->set('selected', [$modem->id, $printer->id])
            ->call('pickRemote', $modem->id, 3);
        $this->assertSame(3, $component->get('remote')[$modem->id]);
        // The same port again takes it back; another one replaces it.
        $component->call('pickRemote', $modem->id, 3);
        $this->assertNull($component->get('remote')[$modem->id]);
        $component->call('pickRemote', $modem->id, 4)->call('save');

        $this->assertSame([$switch->id, 2, 4], [$modem->fresh()->switch_id, $modem->fresh()->switch_port, $modem->fresh()->switch_remote_port]);
        // No port of its own for a device that has none to click.
        $this->assertNull($printer->fresh()->switch_remote_port);
    }

    public function test_the_port_said_by_hand_is_the_wan_port_of_the_router_on_the_map(): void
    {
        $lan = $this->relay();
        $data = json_decode(json_encode($lan->data), true);
        $data['machine']['Networks'][0]['Gateway'] = '192.168.1.1';
        $data['machine']['Networks'][0]['GatewayMac'] = 'AA-BB-CC-00-00-01';
        $lan->forceFill(['data' => json_encode($data)])->saveQuietly();
        $turris = new Device;
        $turris->forceFill(['kind' => 'ping', 'name' => 'Turris', 'os' => '', 'token' => hash('sha256', 'turris'), 'ping_address' => '192.168.1.1', 'ping_prefix' => 24])->save();
        $archer = new Device;
        $archer->forceFill(['kind' => 'ping', 'name' => 'Archer', 'os' => '', 'token' => hash('sha256', 'archer'), 'ping_address' => '192.168.2.1', 'ping_prefix' => 24, 'switch_ports' => 5])->save();

        SwitchService::assign($archer->fresh(), 1, [$turris->id], [$turris->id => 4]);

        $router = collect(\App\Support\NetworkMap::build()['nodes'])->first(fn (array $node) => $node['kind'] === 'gateway' && $node['label'] === 'Turris');
        $this->assertSame(4, $router['wan']);
    }

    public function test_a_device_plugged_into_a_port_the_switch_does_not_have_any_more_has_a_button_to_take_it_off(): void
    {
        $this->actingAs(User::factory()->create());
        $switch = $this->switchDevice();
        $printer = $this->printer();
        $relay = $this->relay();
        SwitchService::record($relay, [['id' => $switch->id, 'status' => 200, 'body' => self::PAGE, 'error' => null]]);
        // Plugged into port 9 once (a port that was one then): the switch has 5 now.
        $printer->forceFill(['switch_id' => $switch->id, 'switch_port' => 9])->save();

        $card = collect(\App\Support\NetworkMap::build()['nodes'])->keyBy('id')['device:'.$switch->id]['switch'];
        $this->assertSame([1, 2, 3, 4, 5, 9], array_column($card['ports'], 'port'));
        $missing = collect($card['ports'])->firstWhere('port', 9);
        $this->assertTrue($missing['missing']);
        $this->assertSame([$printer->displayName], array_column($missing['devices'], 'name'));
        // The dialog of that port opens and takes the device off it.
        Livewire::test(\App\Livewire\Networks\SwitchPort::class, ['deviceId' => $switch->id, 'port' => 9])->assertSee('printer')->set('selected', [])->call('save');
        $this->assertNull($printer->fresh()->switch_id);
    }

    public function test_the_card_of_the_ports_shows_the_devices_plugged_into_a_port_as_links(): void
    {
        $switch = $this->switchDevice();
        $printer = $this->printer();
        $relay = $this->relay();
        SwitchService::record($relay, [['id' => $switch->id, 'status' => 200, 'body' => self::PAGE, 'error' => null]]);
        SwitchService::assign($switch, 3, [$printer->id]);

        $html = view('partials.device.switch-ports', ['device' => $switch->fresh()])->render();

        $this->assertStringContainsString('printer', $html);
        $this->assertStringContainsString(route('devices', ['selectedDeviceId' => $printer->id]), $html);
    }

    public function test_the_server_reads_a_tplink_switch_itself_only_when_no_agent_can(): void
    {
        $switch = $this->switchDevice();
        Cache::flush();
        Http::fake(['http://192.168.1.8/*' => Http::response(self::PAGE)]);

        $this->assertTrue(SwitchService::directDevices()->contains('id', $switch->id));
        $this->assertTrue(SwitchService::readDirect($switch));

        Http::assertSent(fn (Request $request) => $request->method() === 'POST' && str_ends_with($request->url(), '/logon.cgi') && $request['password'] === 's3cret');
        $this->assertCount(5, SwitchService::ports($switch));
        $this->assertSame(2.0, $switch->latestValue('switch.ports.up'));
        // Logged in: no second login. And an agent that brought it lately reads it, not the server.
        Http::fake(['http://192.168.1.8/*' => Http::response(self::PAGE)]);
        SwitchService::readDirect($switch);
        Http::assertNotSent(fn (Request $request) => $request->method() === 'POST');
        $relay = $this->relay();
        SwitchService::record($relay, [['id' => $switch->id, 'status' => 200, 'body' => self::PAGE]]);
        $this->assertFalse(SwitchService::directDevices()->contains('id', $switch->id));
        // The agent fails (no answer): the server does not read in its place, the agent's error stays the error of the device.
        SwitchService::record($relay, [['id' => $switch->id, 'status' => 0, 'body' => null, 'error' => 'no answer']]);
        $this->assertFalse(SwitchService::directDevices()->contains('id', $switch->id));
        // A switch the server does not reach is not an error.
        Cache::flush();
        Http::fake(['http://192.168.1.8/*' => fn () => throw new \Illuminate\Http\Client\ConnectionException('down')]);
        $this->assertFalse(SwitchService::readDirect($switch));
    }

    public function test_a_device_is_read_by_one_agent_and_the_next_one_takes_over_after_repeated_failures(): void
    {
        $switch = $this->switchDevice();
        Cache::flush();
        $first = $this->relay('1.50.1', 'first');
        $second = $this->relay('1.50.1', 'second');
        $reader = fn () => Device::pingAssignments()[$switch->id] ?? null;
        $this->assertSame($first->id, $reader());

        // The agent that fails three times in a row is passed over: the other agent reads it (never both).
        for ($i = 0; $i < SwitchService::READ_FAILURES; $i++) {
            SwitchService::record($first, [['id' => $switch->id, 'status' => 0, 'body' => null, 'error' => 'no answer']]);
        }
        $this->assertSame($second->id, $reader());
        $this->assertSame([], array_column(Device::pingTargetsFor($first), 'id'));
        $this->assertSame([$switch->id], array_column(Device::pingTargetsFor($second), 'id'));

        // The one that read it stays the reader.
        SwitchService::record($second, [['id' => $switch->id, 'status' => 200, 'body' => self::PAGE]]);
        $this->assertSame($second->id, $reader());
        $this->assertSame(2.0, $switch->latestValue('switch.ports.up'));
    }

    public function test_the_snmp_client_encodes_a_request_and_reads_an_answer(): void
    {
        $request = bin2hex(\App\Services\SnmpClient::request(1, 'public', 1234, '1.3.6.1.2.1.2.2.1.8', 20));
        $this->assertSame('302802010104067075626c6963a51b020204d2020100020114300f300d06092b06010201020201080500', $request);

        $oid = hex2bin('2b06010201020201080a');
        $binding = chr(0x30).chr(15).chr(6).chr(10).$oid.chr(2).chr(1).chr(1);
        $list = chr(0x30).chr(strlen($binding)).$binding;
        $body = chr(2).chr(2).chr(0x04).chr(0xd2).chr(2).chr(1).chr(0).chr(2).chr(1).chr(0).$list;
        $pdu = chr(0xA2).chr(strlen($body)).$body;
        $inner = chr(2).chr(1).chr(1).chr(4).chr(6).'public'.$pdu;
        $answer = \App\Services\SnmpClient::response(chr(0x30).chr(strlen($inner)).$inner, 1);

        $this->assertSame(1234, $answer['id']);
        $this->assertSame([['oid' => '1.3.6.1.2.1.2.2.1.8.10', 'value' => '1', 'end' => false]], $answer['items']);
        $this->expectException(\RuntimeException::class);
        \App\Services\SnmpClient::response('garbage', 1);
    }
}
