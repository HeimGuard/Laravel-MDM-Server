<?php

namespace Tests\Feature;

use App\Models\Device;
use App\View\Components\Widgets\DeviceChart;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Blade;
use Tests\TestCase;

class DeviceChartWidgetTest extends TestCase
{
    use RefreshDatabase;

    public function test_status_chart_splits_ok_and_not_ok(): void
    {
        foreach (range(1, 2) as $i) {
            $device = new Device;
            $device->token = hash('sha256', uniqid('', true));
            $device->save();
        }

        $html = Blade::render('<x-widgets.DeviceChart :config="$config" />', ['config' => ['mode' => 'status']]);

        $this->assertStringContainsString('<svg', $html);
        $this->assertStringContainsString('100 %', $html);
    }

    public function test_os_chart_groups_by_family(): void
    {
        $this->assertSame('Windows 11', DeviceChart::family('Microsoft Windows 11 Pro'));
        $this->assertSame('Windows Server', DeviceChart::family('Microsoft Windows Server 2022'));
        $this->assertSame('Ubuntu', DeviceChart::family('Ubuntu 24.04 LTS'));
        $this->assertSame('Linux', DeviceChart::family('Arch Linux'));

        $html = Blade::render('<x-widgets.DeviceChart :config="$config" />', ['config' => ['mode' => 'os']]);
        $this->assertStringContainsString('No devices yet.', $html);
    }
}
