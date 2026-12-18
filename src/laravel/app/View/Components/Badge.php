<?php

namespace App\View\Components;

use Closure;
use Illuminate\Contracts\View\View;
use Illuminate\View\Component;

class Badge extends Component
{
    /**
     * Create a new component instance.
     */
    public function __construct(
        public $size = 'md',
        public $color = '',
        public $variant = '',
        public $icon = '',
        public $border = false,
    ) {
        //
    }

    /** The classes of the badge: a subtle one (tinted, with a border) or a solid one. */
    public function classes(): array
    {
        $classes = ['badge', 'badge-'.$this->size => $this->size != 'md'];

        return $this->variant == 'subtle'
            ? array_merge($classes, ['border', 'border-'.$this->color.'-subtle', 'bg-'.$this->color.'-subtle', 'text-'.$this->color.'-emphasis'])
            : array_merge($classes, ['text-bg-'.$this->color]);
    }

    /**
     * Get the view / contents that represent the component.
     */
    public function render(): View|Closure|string
    {
        return view('components.badge');
    }
}
