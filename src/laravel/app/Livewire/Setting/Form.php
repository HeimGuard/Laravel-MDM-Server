<?php

namespace App\Livewire\Setting;

use SteelAnts\LaravelBoilerplate\Livewire\Setting\Form as BoilerplateSettingForm;

/**
 * The settings form of the package (System > Settings). Its parent FormComponent::store() calls onError()
 * when the validation fails, but the package form does not define it, so an invalid value ended with
 * "Method ...Setting\Form::onError does not exist" (HTTP 500) instead of the validation message.
 */
class Form extends BoilerplateSettingForm
{
    public function onError()
    {
        // The messages are already added to the form by FormComponent::store(); nothing else to do.
    }
}
