<span {{ $attributes->class($classes()) }}
    class="badge bg-primary-subtle text-primary-emphasis border border-primary-subtle"
>
    @if ($icon)
        <i class="badge-icon {{ $icon }}"></i>
    @endif
    {{ $slot }}
</span>
