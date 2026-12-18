{{-- Where something stands, as a small coloured text with an icon: Queued, Installing 40 %, Done,
     Connected. tone: muted (grey), primary, success, warning, danger; spinner: a spinner instead of
     the icon (running). compact: on phones only the icon, so pass the text also as the title. --}}
@props(['icon' => null, 'tone' => 'muted', 'spinner' => false, 'compact' => false])
@php $inner = \App\Services\ComponentService::statusLabel($icon, (bool) $spinner, (bool) $compact, trim((string) $slot)); @endphp
<span {{ $attributes->class(['small text-nowrap', $tone === 'muted' ? 'text-body-secondary' : 'text-'.$tone]) }}>{!! $inner !!}</span>
