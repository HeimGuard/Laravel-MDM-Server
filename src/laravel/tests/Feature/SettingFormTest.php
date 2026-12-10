<?php

namespace Tests\Feature;

use App\Livewire\Setting\Form;
use Livewire\Livewire;
use Tests\TestCase;

class SettingFormTest extends TestCase
{
    public function test_settings_form_has_the_hook_the_parent_calls_on_a_validation_error(): void
    {
        $this->assertTrue(method_exists(Form::class, 'onError'));
        $this->assertTrue(method_exists(Form::class, 'store'));
    }

    public function test_settings_page_uses_the_app_form(): void
    {
        $component = Livewire::new('boilerplate.setting.form');

        $this->assertInstanceOf(Form::class, $component);
    }
}
