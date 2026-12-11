<?php

namespace Tests\Feature;

use App\Livewire\User\DataTable;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Livewire\Livewire;
use SteelAnts\LaravelAuth\Support\Totp;
use Tests\TestCase;

/** MFA: a user with "Enforce MFA" and no authenticator is sent to the set-up page; an admin resets it. */
class MfaTest extends TestCase
{
    use RefreshDatabase;

    public function test_an_enforced_user_without_an_authenticator_is_sent_to_the_set_up_page(): void
    {
        $user = User::factory()->create(['totp_force' => true, 'totp_secret' => null]);

        $this->actingAs($user)->get('/devices')->assertRedirect(route('totp.prompt'));
    }

    public function test_a_user_without_enforcement_is_not_sent_to_the_set_up_page(): void
    {
        $user = User::factory()->create(['totp_force' => false, 'totp_secret' => null]);

        $this->actingAs($user)->get('/devices')->assertOk();
    }

    public function test_an_enforced_user_with_an_authenticator_must_enter_its_code(): void
    {
        $secret = Totp::generateSecret();
        $user = User::factory()->create(['totp_force' => true, 'totp_secret' => $secret, 'totp_confirmed_at' => now()]);

        $this->actingAs($user)->get('/devices')->assertRedirect(route('totp.prompt'));

        $this->actingAs($user)->post(route('totp.verify'), ['code' => Totp::generateCode($secret)])->assertRedirect();
        $this->get('/devices')->assertOk();
    }

    public function test_a_system_admin_resets_the_authenticator_of_a_user(): void
    {
        $admin = User::factory()->create();
        config(['boilerplate.system_admins' => [(string) $admin->id]]);
        $user = User::factory()->create(['totp_force' => true, 'totp_secret' => Totp::generateSecret(), 'totp_confirmed_at' => now()]);
        $this->actingAs($admin);

        Livewire::test(DataTable::class)->call('resetMfa', $user->id);

        $user = $user->fresh();
        $this->assertNull($user->totp_secret);
        $this->assertNull($user->totp_confirmed_at);
        $this->assertTrue((bool) $user->totp_force, 'the enforcement stays');
    }

    public function test_a_normal_user_cannot_reset_an_authenticator(): void
    {
        $admin = User::factory()->create();
        config(['boilerplate.system_admins' => [(string) $admin->id]]);
        $user = User::factory()->create(['totp_secret' => Totp::generateSecret(), 'totp_confirmed_at' => now()]);
        $other = User::factory()->create(['totp_secret' => Totp::generateSecret()]);
        $this->actingAs($user);

        Livewire::test(DataTable::class)->call('resetMfa', $other->id)->assertForbidden();

        $this->assertNotNull($other->fresh()->totp_secret);
    }
}
