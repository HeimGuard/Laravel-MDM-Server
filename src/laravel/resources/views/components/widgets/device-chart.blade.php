{{-- Pie chart in SVG (no chart library): each slice is a circle stroke of its share. --}}
<div class="card card-body h-100" x-on:mdm-devices-changed.window="$wire.$refresh()">
    <div class="lh-1 mb-3">
        <h5 class="mb-0">{{ $config['name'] }}</h5>
        <small class="text-body-secondary">{{ $config['description'] }}</small>
    </div>

    @if ($total === 0)
        <div class="text-body-secondary">{{ __('No devices yet.') }}</div>
    @else
        @php
            $offset = 0;
            $label = $os ? __('Operating systems') : __('OK against not OK');
        @endphp
        <div class="d-flex align-items-center gap-4 flex-wrap">
            <svg viewBox="0 0 32 32" width="140" height="140" role="img" aria-label="{{ $label }}" style="transform: rotate(-90deg);">
                @foreach ($slices as $slice)
                    @php $share = $slice['count'] / $total * 100; @endphp
                    <circle r="16" cx="16" cy="16" fill="transparent" stroke="{{ $slice['color'] }}" stroke-width="32"
                            stroke-dasharray="{{ round($share, 3) }} {{ round(100 - $share, 3) }}" stroke-dashoffset="{{ -round($offset, 3) }}" pathLength="100">
                        <title>{{ $slice['label'] }}: {{ $slice['count'] }} ({{ round($share) }} %)</title>
                    </circle>
                    @php $offset += $share; @endphp
                @endforeach
            </svg>
            <ul class="list-unstyled small mb-0">
                @foreach ($slices as $slice)
                    <li class="d-flex align-items-center gap-2">
                        <span class="d-inline-block rounded-1" style="width: .75rem; height: .75rem; background: {{ $slice['color'] }};"></span>
                        <span>{{ $slice['label'] }}</span>
                        <span class="text-body-secondary ms-auto ps-3">{{ $slice['count'] }} · {{ round($slice['count'] / $total * 100) }} %</span>
                    </li>
                @endforeach
            </ul>
        </div>
    @endif
</div>
