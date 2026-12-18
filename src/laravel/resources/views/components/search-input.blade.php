{{-- The search field above a list or a table: small, at most 20rem wide (it shrinks on phones).
     placeholder defaults to "Search" and is also its aria-label; wire:model / x-model and classes
     (flex-grow-1, mb-3, ...) are passed through. width: another max width, or null for none. --}}
@props(['width' => '20rem'])
@php $defaults = \App\Services\ComponentService::searchInput($attributes, $width); @endphp
<input {{ $attributes->class(['form-control form-control-sm'])->merge($defaults, false) }}>
