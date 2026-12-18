{{-- A small button with an icon and a label (an <a> with href). variant: light (default), primary,
     outline-primary, ...; icon: "fas fa-download"; tone: the text colour of the icon (e.g. "primary").
     Rule for the tint: the icon of a light button is not tinted (tone null), except the primary action
     of a row (Update, Install) which is "primary".
     loading: the wire:target of the action; while it runs a spinner takes the place of the icon.
     busy: the same spinner for an action that is already running (the state comes from the server).
     Rule for the label on phones: only the buttons in a row of a table or a list (where the space is
     tight: the Update button of an update row, Scan in a network row) pass compact, the label is then
     shown from sm up and the button needs a title (it is also the aria-label). Toolbar and page header
     buttons always keep their label, and buttons side by side behave the same.
     wire:click, wire:loading.attr, title, disabled, x-on:click and classes are passed through. --}}
@props(['icon' => null, 'variant' => 'light', 'tone' => null, 'compact' => false, 'loading' => null, 'busy' => false, 'href' => null])
@php $button = \App\Services\ComponentService::button($attributes, trim((string) $slot), $icon, $variant, $tone, (bool) $compact, $loading, (bool) $busy, $href); @endphp
<{{ $button['tag'] }} {{ $button['attrs'] }}>{!! $button['content'] !!}</{{ $button['tag'] }}>
