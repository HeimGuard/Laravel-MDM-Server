<div @if ($upgrade && $upgrade['status'] === 'running') wire:poll.5s @endif>
@if ($enabled)
    @php
        $running = $upgrade && $upgrade['status'] === 'running';
        $bytes = fn ($value) => $value === null ? '–' : \Illuminate\Support\Number::fileSize((float) $value, 1);
        $pct = fn ($value) => $value === null ? '–' : number_format((float) $value, 1).' %';
        $tone = fn ($value) => $value === null ? '' : ($value >= 90 ? 'text-danger' : ($value >= 75 ? 'text-warning-emphasis' : ''));
    @endphp
    <div class="card mt-3">
        <div class="card-body">
            <div class="d-flex align-items-center mb-2 gap-2">
                <h2 class="h6 fw-semibold mb-0 me-auto"><i class="fas fa-server me-1"></i>{{ __('Proxmox') }}</h2>
                @if ($state !== null)
                    <span class="small {{ $state['ok'] ? 'text-body-secondary' : 'text-danger' }}" title="{{ $state['at'] }}">{{ $state['ok'] ? __('Read :time', ['time' => \Illuminate\Support\Carbon::parse($state['at'])->diffForHumans()]) : $state['error'] }}</span>
                @endif
                <x-button icon="fas fa-sync" loading="readNow" wire:click="readNow">{{ __('Read now') }}</x-button>
            </div>
            @if ($message)
                <x-notice :type="$failed ? 'danger' : 'info'">{{ $message }}</x-notice>
            @endif
            @if ($upgrade)
                <x-notice :type="$upgrade['status'] === 'failed' ? 'danger' : ($upgrade['status'] === 'ok' ? 'success' : 'info')">
                    @if ($upgrade['status'] === 'running')
                        {{ __('Upgrading the packages of :node …', ['node' => $upgrade['node']]) }}
                    @elseif ($upgrade['status'] === 'ok')
                        {{ __('The packages of :node were upgraded.', ['node' => $upgrade['node']]) }}
                    @else
                        {{ __('The upgrade of :node failed: :error', ['node' => $upgrade['node'], 'error' => $upgrade['message']]) }}
                    @endif
                </x-notice>
            @endif
            @if ($state === null)
                <div class="small text-body-secondary">{{ __('Nothing read yet: the server reads the host every minute. Check the address of the device, the token and that the server reaches port 8006 if it stays empty.') }}</div>
            @endif
            @if ($state !== null && $state['ok'] && ! empty($state['notes']))
                <x-notice type="warning">{{ implode(' ', $state['notes']) }}</x-notice>
            @endif

            @if (count($overview['nodes']) > 0)
                <div class="table-responsive">
                    <table class="table table-sm align-middle mb-0 small">
                        <thead><tr class="text-body-secondary">
                            <th>{{ __('Node') }}</th><th class="text-end">CPU</th><th class="text-end">{{ __('Memory') }}</th><th class="text-end">{{ __('Disk') }}</th><th class="text-end">{{ __('Updates') }}</th><th></th>
                        </tr></thead>
                        <tbody>
                            @foreach ($overview['nodes'] as $node)
                                @php $agent = \App\Services\ProxmoxService::agentOf($node['name']); @endphp
                                <tr>
                                    <td class="fw-medium">{{ $node['name'] }} @if ($node['status'] !== 'online')<span class="badge text-bg-danger">{{ __('Offline') }}</span>@endif</td>
                                    <td class="text-end {{ $tone($node['cpu']) }}">{{ $pct($node['cpu']) }}</td>
                                    <td class="text-end {{ $tone($node['mem_pct']) }}">{{ $pct($node['mem_pct']) }} <span class="text-body-secondary">/ {{ $bytes($node['memory']) }}</span></td>
                                    <td class="text-end {{ $tone($node['disk_pct']) }}">{{ $pct($node['disk_pct']) }}</td>
                                    <td class="text-end">{{ $node['updates'] === null ? '–' : (int) $node['updates'] }}</td>
                                    <td class="text-end text-nowrap">
                                        @if ($sshEnabled)
                                            <x-button icon="fas fa-download" tone="primary" :busy="$running" :disabled="$running" wire:click="upgrade({{ \Illuminate\Support\Js::from($node['name']) }})" wire:confirm="{{ __('Upgrade all packages of :node now (apt-get dist-upgrade)? The host may need a restart afterwards.', ['node' => $node['name']]) }}">{{ __('Upgrade') }}</x-button>
                                        @elseif ($agent)
                                            <a class="btn btn-sm btn-light" href="{{ route('devices', ['selectedDeviceId' => $agent->id]) }}" title="{{ __('Proxmox has no API call that upgrades packages: install them with the MDM agent of this node') }}">{{ __('Install updates (agent)') }}</a>
                                        @else
                                            <span class="small text-body-secondary" title="{{ __('Make an SSH key for this host first (Proxmox settings).') }}"><i class="fas fa-key"></i></span>
                                        @endif
                                        <x-button icon="fas fa-redo" compact title="{{ __('Refresh the package list') }}" wire:click="refreshUpdates({{ \Illuminate\Support\Js::from($node['name']) }})">{{ __('Refresh the package list') }}</x-button>
                                    </td>
                                </tr>
                            @endforeach
                        </tbody>
                    </table>
                </div>
            @endif

            @if (count($overview['storages']) > 0)
                <div class="fw-semibold small mt-3 mb-1">{{ __('Storage') }}</div>
                <div class="d-flex flex-wrap gap-2 small">
                    @foreach ($overview['storages'] as $storage)
                        <span class="badge text-bg-light fw-normal {{ $tone($storage['used_pct']) }}">{{ $storage['name'] }} · {{ $pct($storage['used_pct']) }}</span>
                    @endforeach
                </div>
            @endif

            @if (count($overview['disks']) > 0)
                <div class="fw-semibold small mt-3 mb-1">{{ __('Disks') }}</div>
                <div class="table-responsive">
                    <table class="table table-sm align-middle mb-0 small">
                        <tbody>
                            @foreach ($overview['disks'] as $disk)
                                <tr>
                                    <td class="font-monospace">{{ $disk['node'] }}:{{ $disk['path'] }}</td>
                                    <td>{{ $disk['model'] }}</td>
                                    <td class="text-end">{{ $bytes($disk['size']) }}</td>
                                    <td class="text-end"><span class="badge text-bg-{{ in_array(strtoupper($disk['health']), ['PASSED', 'OK'], true) ? 'success' : (in_array(strtoupper($disk['health']), ['', 'UNKNOWN'], true) ? 'secondary' : 'danger') }}">{{ $disk['health'] !== '' ? $disk['health'] : '?' }}</span>@if ($disk['wearout'] !== null) <span class="text-body-secondary">{{ __('wear :percent %', ['percent' => $disk['wearout']]) }}</span>@endif</td>
                                </tr>
                            @endforeach
                        </tbody>
                    </table>
                </div>
            @endif

            @if (count($overview['guests']) > 0)
                <div class="fw-semibold small mt-3 mb-1">{{ __('Virtual machines and containers') }} ({{ count($overview['guests']) }})</div>
                <div class="table-responsive" style="max-height: 16rem; overflow: auto">
                    <table class="table table-sm align-middle mb-0 small">
                        <tbody>
                            @foreach ($overview['guests'] as $guest)
                                <tr>
                                    <td class="text-body-secondary">{{ $guest['type'] === 'lxc' ? 'CT' : 'VM' }} {{ $guest['name'] }}</td>
                                    <td class="text-body-secondary">{{ \Illuminate\Support\Arr::get($guest, 'node') }}</td>
                                    <td class="text-end"><span class="badge text-bg-{{ $guest['status'] === 'running' ? 'success' : 'secondary' }}">{{ $guest['status'] }}</span></td>
                                </tr>
                            @endforeach
                        </tbody>
                    </table>
                </div>
            @endif

            @if (count($overview['updates']) > 0)
                <div class="fw-semibold small mt-3 mb-1">{{ __('Available updates') }} ({{ count($overview['updates']) }})</div>
                <div class="table-responsive" style="max-height: 16rem; overflow: auto">
                    <table class="table table-sm align-middle mb-0 small">
                        <tbody>
                            @foreach ($overview['updates'] as $update)
                                <tr>
                                    <td class="font-monospace">{{ $update['package'] }}</td>
                                    <td class="text-body-secondary">{{ $update['from'] }} → {{ $update['to'] }}</td>
                                    <td class="text-body-secondary text-end">{{ $update['node'] }}</td>
                                </tr>
                            @endforeach
                        </tbody>
                    </table>
                </div>
            @endif

            @if ($overview['events']->isNotEmpty())
                <div class="fw-semibold small mt-3 mb-1">{{ __('System tasks') }}</div>
                <ul class="list-unstyled small mb-0">
                    @foreach ($overview['events'] as $event)
                        <li class="d-flex gap-2"><span class="text-body-secondary text-nowrap">{{ $event->occurred_at->format('j. n. H:i') }}</span><span class="{{ $event->type === 'proxmox_task_failed' ? 'text-danger' : '' }}">{{ $event->message }}</span></li>
                    @endforeach
                </ul>
            @endif
        </div>
    </div>
@endif
</div>
