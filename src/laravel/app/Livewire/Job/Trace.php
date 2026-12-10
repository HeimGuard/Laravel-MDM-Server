<?php

namespace App\Livewire\Job;

use Livewire\Component;
use App\Services\JobsService;
use SteelAnts\LaravelBoilerplate\Attributes\AllowInModal;

#[AllowInModal(ability: 'is-system-admin')]
class Trace extends Component
{
    public $exception = '';

    public function mount($job_uuid)
    {
        $this->exception = JobsService::findFailed($job_uuid)['exception'] ?? '';
    }

    public function render()
    {
        return <<<'blade'
            <pre>{{ $exception }}</pre>
        blade;
    }
}
