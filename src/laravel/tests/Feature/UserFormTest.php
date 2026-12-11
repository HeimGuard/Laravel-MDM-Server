<?php

namespace Tests\Feature;

use App\Livewire\User\Form;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Livewire\Livewire;
use Tests\TestCase;

/** The form of the users is for system admins; there is no policy of the User model, the Gate decides. */
class UserFormTest extends TestCase
{
    use RefreshDatabase;

    public function test_a_system_admin_creates_and_edits_a_user(): void
    {
        $admin = User::factory()->create();
        config(['boilerplate.system_admins' => [(string) $admin->id]]);
        $this->actingAs($admin);

        Livewire::test(Form::class)
            ->set('properties.name', 'Petr Lenz')
            ->set('properties.email', 'pele@example.com')
            ->set('properties.password', 'secret-password')
            ->set('properties.password_confirmation', 'secret-password')
            ->call('submit')
            ->assertHasNoErrors();

        $user = User::where('email', 'pele@example.com')->firstOrFail();

        Livewire::test(Form::class, ['user_id' => $user->id])
            ->set('properties.name', 'Petr L.')
            ->call('submit');

        $this->assertSame('Petr L.', $user->fresh()->name);
    }

    public function test_a_normal_user_cannot_create_a_user(): void
    {
        $this->actingAs(User::factory()->create());
        config(['boilerplate.system_admins' => []]);

        Livewire::test(Form::class)
            ->set('properties.name', 'X')
            ->set('properties.email', 'x@example.com')
            ->set('properties.password', 'secret-password')
            ->set('properties.password_confirmation', 'secret-password')
            ->call('submit')
            ->assertForbidden();

        $this->assertDatabaseMissing('users', ['email' => 'x@example.com']);
    }
}
