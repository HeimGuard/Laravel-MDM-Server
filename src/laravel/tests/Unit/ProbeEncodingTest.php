<?php

namespace Tests\Unit;

use App\Services\SwitchService;
use PHPUnit\Framework\TestCase;

class ProbeEncodingTest extends TestCase
{
    public function test_base64_bodies_of_a_probe_are_text_again(): void
    {
        $page = '<html><script>alert(1)</script></html>';
        $probe = SwitchService::decoded(['id' => 3, 'encoding' => 'base64', 'body' => base64_encode($page), 'bodies' => [['path' => '/api2/json/x', 'status' => 200, 'body' => base64_encode('{"a":1}')]]]);

        $this->assertSame($page, $probe['body']);
        $this->assertSame('{"a":1}', $probe['bodies'][0]['body']);
    }

    public function test_a_probe_of_an_older_agent_is_left_as_it_is(): void
    {
        $probe = ['id' => 3, 'body' => '<html></html>'];

        $this->assertSame($probe, SwitchService::decoded($probe));
    }

    public function test_a_body_that_is_not_base64_is_dropped(): void
    {
        $this->assertNull(SwitchService::decoded(['encoding' => 'base64', 'body' => '<html>'])['body']);
    }
}
