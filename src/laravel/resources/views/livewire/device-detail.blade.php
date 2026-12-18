{{-- Polls faster while a command is on its way (install buttons, history). data-keep-tab: see tabs-state.js. --}}
<div data-keep-tab>
    @php
        $moduleUpdates = $selectedDevice->moduleUpdates;
        $containerUpdates = $selectedDevice->containerUpdates();
        $hasUpdates = count($selectedDevice->updates) > 0 || count($selectedDevice->apps_packages_updates) > 0 || count($moduleUpdates) > 0 || count($containerUpdates) > 0;
        // Phased and held back updates cannot be installed now, they do not raise a warning.
        $pendingUpdates = count($selectedDevice->installableUpdates) + count($selectedDevice->apps_packages_updates) + count($moduleUpdates) + count($selectedDevice->pullableContainerUpdates());
        $power = $selectedDevice->batteryLevel;
        $pluggedIn = $selectedDevice->pluggedIn;
        $services = $selectedDevice->services;
        $failedServices = collect($services)->where('State', '!=', 'running')->count();
        $docker = $selectedDevice->docker;
        $stoppedContainers = collect($docker['containers'] ?? [])->where('State', '!=', 'running')->count();
        $diskHealth = $selectedDevice->showDiskHealth ? $selectedDevice->diskHealth : null;
        // Latest run of each script on this device.
        $scriptRuns = $selectedDevice->scriptRuns()->with('script')
            ->whereIn('id', \App\Models\ScriptRun::query()->selectRaw('max(id)')->where('device_id', $selectedDevice->id)->groupBy('script_id'))
            ->latest('id')->get();
        $failedScripts = $scriptRuns->whereIn('status', ['failed', 'error', 'rejected'])->count();
        // Security inventory (agents 1.17.0+) and the scanner's findings that need attention.
        // Any device: with an inventory, events (logs of the agent, syslog) or findings (a ping-only device has no inventory).
        $hasSecurity = $selectedDevice->securityInventory()->exists()
            || $selectedDevice->sendsSyslog
            || \App\Models\SecurityEvent::query()->forDevice($selectedDevice->id)->exists();
        $securityFindings = $selectedDevice->securityFindings()->active()->get();
        $securitySevere = $securityFindings->whereIn('severity', ['critical', 'high'])->count();
        // The tab from the URL (?tab=), or the first one this device has.
        $tabs = array_keys(array_filter([
            // Alerts, the ping monitor and the metrics of every device.
            'overview' => true,
            // Volumes and the health of the disks under them.
            'drives' => !empty($selectedDevice->drives) || $diskHealth !== null,
            'updates' => $hasUpdates,
            'networks' => count($selectedDevice->networks) > 0,
            'services' => count($services) > 0,
            'docker' => $docker !== null,
            'scripts' => $scriptRuns->isNotEmpty(),
            'security' => $hasSecurity || $securityFindings->isNotEmpty(),
            // Always, also of a ping-only device: its pings, wakes and port scans (empty until the first).
            'history' => true,
            'agent' => ! $selectedDevice->isPingOnly,
        ]));
        $updatesRunning = \App\Models\Device::findActive($activeCommands, 'doUpdates');
        // Disk health was a tab of its own (old links: ?tab=health).
        $tab = $tab === 'health' ? 'drives' : $tab;
        $activeTab = in_array($tab, $tabs, true) ? $tab : ($tabs[0] ?? null);
    @endphp

    <div class="card">
        <div class="card-body position-relative">
            {{-- Room for the power state, the bell and the menu of device-commands in the top right corner. --}}
            <div class="device-head d-flex align-items-start gap-3 {{ $selectedDevice->offline || $selectedDevice->isPingOnly ? '' : ($power !== null ? 'has-battery' : 'has-plug') }}">
                <div class="flex-grow-1 min-w-0">
                    @if ($editMode)
                        <div class="d-flex gap-2">
                            <input aria-label="{{ __('Name') }}" class="form-control" id="friendlyName" type="text" wire:model="friendlyName" wire:keydown.enter="saveFriendlyName" wire:keydown.escape="$set('editMode', false)">
                            <button class="btn btn-primary" type="button" wire:click="saveFriendlyName">{{ __('Save') }}</button>
                            <button class="btn btn-light" type="button" wire:click="$set('editMode', false)">{{ __('Cancel') }}</button>
                        </div>
                    @else
                        {{-- Renamed from the device menu (⋯). --}}
                        <h2 class="d-flex align-items-center gap-3 mb-2 text-break">
                            <x-icon-tile :icon="$selectedDevice->typeIcon" size="lg" title="{{ __(ucfirst($selectedDevice->type)) }}" tone="primary" />
                            <span class="min-w-0">{{ $selectedDevice->DisplayName }}</span>
                        </h2>
                    @endif

                    <div class="text-body-secondary small d-flex flex-wrap align-items-center column-gap-3 row-gap-1">
                        @if ($selectedDevice->offline)
                            <x-badge color="secondary" size="sm" variant="subtle" title="{{ ($selectedDevice->last_seen_at ?? $selectedDevice->updated_at)?->toDateTimeString() }}">
                                {{ __('Offline') }} · {{ ($selectedDevice->last_seen_at ?? $selectedDevice->updated_at)?->diffForHumans() }}
                            </x-badge>
                        @else
                            <x-badge color="success" size="sm" variant="subtle">
                                {{ __('Online') }}
                                @foreach ($selectedDevice->connectedIntegrations as [$sourceKey, $sourceIcon, $sourceTitle])
                                    <i class="{{ $sourceIcon }} ms-1" data-source="{{ $sourceKey }}" title="{{ __('Connected through') }}: {{ $sourceTitle }}"></i>
                                @endforeach
                            </x-badge>
                        @endif
                        @if ($selectedDevice->sendsSyslog)
                            <span title="{{ __('Sends syslog to the server') }}"><i class="fas fa-stream me-1"></i>{{ __('Syslog') }}</span>
                        @endif
                        @if (! $selectedDevice->offline && $power !== null)
                            {{-- On phones here, beside the buttons on wider screens. --}}
                            <span class="d-sm-none" title="{{ $pluggedIn ? __('Charging') : ($pluggedIn === false ? __('On battery') : __('Battery')) }}">
                                @if ($pluggedIn)<i class="fas fa-bolt text-warning me-1"></i>@endif<i class="fas {{ $power < 20 ? 'fa-battery-quarter' : ($power < 85 ? 'fa-battery-half' : 'fa-battery-full') }} me-1"></i>{{ $power }} %
                            </span>
                        @endif
                        @if (!empty($selectedDevice->os))
                            <span><i class="{{ $selectedDevice->platformIcon ?? 'fas fa-info-circle' }} me-1"></i>{{ $selectedDevice->os }}</span>
                        @endif
                        @if (!$selectedDevice->offline)
                            @if (!empty($selectedDevice->lastLogonUser))
                                <span title="{{ __('Last logged on user') }}"><i class="fas fa-user me-1"></i>{{ $selectedDevice->lastLogonUser }}</span>
                            @endif
                            @if (!empty($selectedDevice->NiceUptime))
                                <span title="{{ __('Uptime') }}: {{ \Carbon\CarbonInterval::seconds($selectedDevice->uptimeSeconds)->cascade()->forHumans() }}"><i class="far fa-clock me-1"></i>{{ $selectedDevice->NiceUptime }}</span>
                            @endif
                        @endif
                        @if (!empty($selectedDevice->data->machine->Processor))
                            <span><i class="fas fa-microchip me-1"></i>{{ $selectedDevice->data->machine->Processor }} ({{ __(':count cores', ['count' => $selectedDevice->data->machine->Cores ?? '?']) }})</span>
                        @endif
                        @if ($virtualization = $selectedDevice->virtualization)
                            <span title="{{ $virtualization['type'] === 'container' ? __('Runs in a container') : __('Runs in a virtual machine') }}">
                                <i class="{{ $virtualization['type'] === 'container' ? 'fas fa-box' : 'fas fa-clone' }} me-1"></i>{{ $virtualization['label'] }}
                            </span>
                        @endif
                    </div>

                    @if ($editTags)
                        <div class="d-flex gap-2 mt-2">
                            <input aria-label="{{ __('Tags') }}" class="form-control form-control-sm" list="device-tag-options" placeholder="{{ __('servers, family, …') }}" type="text" wire:model="tagsText" wire:keydown.enter="saveTags" wire:keydown.escape="$set('editTags', false)" autofocus>
                            <datalist id="device-tag-options">
                                @foreach (\App\Models\Device::allTags() as $tagOption)
                                    <option value="{{ $tagOption }}"></option>
                                @endforeach
                            </datalist>
                            <button class="btn btn-sm btn-primary" type="button" wire:click="saveTags">{{ __('Save') }}</button>
                            <button class="btn btn-sm btn-light" type="button" wire:click="$set('editTags', false)">{{ __('Cancel') }}</button>
                        </div>
                        <div class="form-text">{{ __('Separate tags with commas.') }}</div>
                    @elseif ($selectedDevice->tagList !== [])
                        <x-tags class="align-items-center mt-2" :tags="$selectedDevice->tagList" links>
                            <button class="btn btn-sm btn-link text-body-secondary p-0 ms-1" type="button" title="{{ __('Edit tags') }}" wire:click="startEditTags">
                                <i class="fas fa-pen small"></i>
                            </button>
                        </x-tags>
                    @else
                        {{-- Without tags the row stays (same height as with them), with a way to add some. --}}
                        <div class="mdm-tags align-items-center mt-2">
                            <span aria-hidden="true" class="invisible" style="width: 0; overflow: hidden"><x-tag tag="-" /></span>
                            <button class="btn btn-sm btn-link text-body-secondary text-decoration-none p-0 small" type="button" wire:click="startEditTags">
                                <i class="fas fa-tag me-1"></i>{{ __('Add tags') }}
                            </button>
                        </div>
                    @endif
                </div>

            </div>

            @livewire('device-commands', ['selectedDeviceId' => $selectedDevice->id], key('device-commands' . $selectedDevice->id))
        </div>
    </div>

    {{-- Ping-only devices only get the tabs they have data for (and Overview, History). --}}
    <div class="mt-4">
        {{-- Scrolls sideways when the tabs do not fit; the active one is kept in view. The wrapper
             scrolls, not the list: it would clip the underline of the active tab. --}}
        <div class="nav-tabs-scroll" x-init="$nextTick(() => { const tab = $el.querySelector('.nav-link.active'); if (tab) $el.scrollLeft = Math.max(0, tab.getBoundingClientRect().right - $el.getBoundingClientRect().right + $el.scrollLeft + 16) })">
        <ul class="nav nav-tabs flex-nowrap text-nowrap" role="tablist">
            <li class="nav-item" role="presentation">
                <button aria-controls="overview-tab-pane" aria-selected="{{ $activeTab === 'overview' ? 'true' : 'false' }}" class="nav-link {{ $activeTab === 'overview' ? 'active' : '' }}" x-on:click="$wire.set('tab', 'overview')" data-bs-target="#overview-tab-pane" data-bs-toggle="tab" id="overview-tab" role="tab" type="button">
                    <i class="fas fa-th-large me-2"></i>{{ __('Overview') }}
                </button>
            </li>
            @if (!empty($selectedDevice->drives) || $diskHealth !== null)
                <li class="nav-item" role="presentation">
                    <button aria-controls="drives-tab-pane" aria-selected="{{ $activeTab === 'drives' ? 'true' : 'false' }}" class="nav-link {{ $activeTab === 'drives' ? 'active' : '' }}" x-on:click="$wire.set('tab', 'drives')" data-bs-target="#drives-tab-pane" data-bs-toggle="tab" id="drives-tab" role="tab" type="button">
                        <i class="fas fa-hdd me-2"></i>{{ __('Drives') }}
                        @if ($diskHealth !== null && $selectedDevice->diskHealthProblem)
                            <i aria-label="{{ __('A disk reports a problem') }}" class="fas fa-exclamation-triangle text-danger ms-1" role="img" title="{{ __('A disk reports a problem') }}"></i>
                        @endif
                    </button>
                </li>
            @endif
            @if ($hasUpdates)
                <li class="nav-item" role="presentation">
                    <button aria-controls="updates-tab-pane" aria-selected="{{ $activeTab === 'updates' ? 'true' : 'false' }}" class="nav-link {{ $activeTab === 'updates' ? 'active' : '' }}" x-on:click="$wire.set('tab', 'updates')" data-bs-target="#updates-tab-pane" data-bs-toggle="tab" id="updates-tab" role="tab" type="button">
                        <i class="fas fa-sync me-2"></i>{{ __('Updates') }}
                        {{-- The containers count as the other sources; Install all pulls their images too. --}}
                        @if ($pendingUpdates > 0)
                            <x-badge class="ms-1" :color="count($selectedDevice->installableUpdates) > 0 ? 'warning' : 'secondary'" size="sm" variant="subtle" title="{{ __('Installable updates') }}">{{ $pendingUpdates }}</x-badge>
                        @endif
                    </button>
                </li>
            @endif
            @if (count($selectedDevice->networks) > 0)
                <li class="nav-item" role="presentation">
                    <button aria-controls="networks-tab-pane" aria-selected="{{ $activeTab === 'networks' ? 'true' : 'false' }}" class="nav-link {{ $activeTab === 'networks' ? 'active' : '' }}" x-on:click="$wire.set('tab', 'networks')" data-bs-target="#networks-tab-pane" data-bs-toggle="tab" id="networks-tab" role="tab" type="button">
                        <i class="fas fa-network-wired me-2"></i>{{ __('Networks') }}
                    </button>
                </li>
            @endif
            @if (count($services) > 0)
                <li class="nav-item" role="presentation">
                    <button aria-controls="services-tab-pane" aria-selected="{{ $activeTab === 'services' ? 'true' : 'false' }}" class="nav-link {{ $activeTab === 'services' ? 'active' : '' }}" x-on:click="$wire.set('tab', 'services')" data-bs-target="#services-tab-pane" data-bs-toggle="tab" id="services-tab" role="tab" type="button">
                        <i class="fas fa-cogs me-2"></i>{{ __('Services') }}
                        @if ($failedServices > 0)
                            <x-badge class="ms-1" color="danger" size="sm" variant="subtle" title="{{ __('Not running') }}">{{ $failedServices }}</x-badge>
                        @endif
                    </button>
                </li>
            @endif
            @if ($docker !== null)
                <li class="nav-item" role="presentation">
                    <button aria-controls="docker-tab-pane" aria-selected="{{ $activeTab === 'docker' ? 'true' : 'false' }}" class="nav-link {{ $activeTab === 'docker' ? 'active' : '' }}" x-on:click="$wire.set('tab', 'docker')" data-bs-target="#docker-tab-pane" data-bs-toggle="tab" id="docker-tab" role="tab" type="button">
                        <i class="fab fa-docker me-2"></i>{{ __('Docker') }}
                        @if ($stoppedContainers > 0)
                            <x-badge class="ms-1" color="secondary" size="sm" variant="subtle" title="{{ __('Not running') }}">{{ $stoppedContainers }}</x-badge>
                        @endif
                    </button>
                </li>
            @endif
            @if ($scriptRuns->isNotEmpty())
                <li class="nav-item" role="presentation">
                    <button aria-controls="scripts-tab-pane" aria-selected="{{ $activeTab === 'scripts' ? 'true' : 'false' }}" class="nav-link {{ $activeTab === 'scripts' ? 'active' : '' }}" x-on:click="$wire.set('tab', 'scripts')" data-bs-target="#scripts-tab-pane" data-bs-toggle="tab" id="scripts-tab" role="tab" type="button">
                        <i class="fas fa-scroll me-2"></i>{{ __('Scripts') }}
                        @if ($failedScripts > 0)
                            <x-badge class="ms-1" color="danger" size="sm" variant="subtle" title="{{ __('Failed') }}">{{ $failedScripts }}</x-badge>
                        @endif
                    </button>
                </li>
            @endif
            @if ($hasSecurity || $securityFindings->isNotEmpty())
                <li class="nav-item" role="presentation">
                    <button aria-controls="security-tab-pane" aria-selected="{{ $activeTab === 'security' ? 'true' : 'false' }}" class="nav-link {{ $activeTab === 'security' ? 'active' : '' }}" x-on:click="$wire.set('tab', 'security')" data-bs-target="#security-tab-pane" data-bs-toggle="tab" id="security-tab" role="tab" type="button">
                        <i class="fas fa-shield-alt me-2"></i>{{ __('Security') }}
                        @if ($securityFindings->isNotEmpty())
                            <x-badge class="ms-1" :color="$securitySevere > 0 ? 'danger' : 'warning'" size="sm" variant="subtle" title="{{ __('Findings') }}">{{ $securityFindings->count() }}</x-badge>
                        @endif
                    </button>
                </li>
            @endif
                <li class="nav-item" role="presentation">
                    <button aria-controls="history-tab-pane" aria-selected="{{ $activeTab === 'history' ? 'true' : 'false' }}" class="nav-link {{ $activeTab === 'history' ? 'active' : '' }}" x-on:click="$wire.set('tab', 'history')" data-bs-target="#history-tab-pane" data-bs-toggle="tab" id="history-tab" role="tab" type="button">
                        <i class="fas fa-history me-2"></i>{{ __('History') }}
                    </button>
                </li>
            @unless ($selectedDevice->isPingOnly)
            <li class="nav-item" role="presentation">
                <button aria-controls="agent-tab-pane" aria-selected="{{ $activeTab === 'agent' ? 'true' : 'false' }}" class="nav-link {{ $activeTab === 'agent' ? 'active' : '' }}" x-on:click="$wire.set('tab', 'agent')" data-bs-target="#agent-tab-pane" data-bs-toggle="tab" id="agent-tab" role="tab" type="button">
                    <i class="fas fa-robot me-2"></i>{{ __('Agent') }}
                    @if (!empty($selectedDevice->data) && ($selectedDevice->agentOutdated || ! $selectedDevice->signsRequests))
                        @php $agentWarning = $selectedDevice->agentOutdated ? __('A newer agent is available') : __('Unsigned agent'); @endphp
                        <i aria-label="{{ $agentWarning }}" class="fas fa-exclamation-triangle text-warning ms-1" role="img" title="{{ $agentWarning }}"></i>
                    @endif
                </button>
            </li>
            @endunless
        </ul>
        </div>

        <div class="tab-content pt-3">
            <div aria-labelledby="overview-tab" class="tab-pane fade {{ $activeTab === 'overview' ? 'show active' : '' }}" id="overview-tab-pane" role="tabpanel" tabindex="0">
                @if ($activeTab === 'overview')
                {{-- Ping-only devices have no report, but alerts of their own, above the graph like the ones of the other devices (another address, a failed wake). --}}
                @if (!empty($selectedDevice->data) || $selectedDevice->isPingOnly)
                    @livewire('device-alerts', ['selectedDeviceId' => $selectedDevice->id], key('device-alerts' . $selectedDevice->id))
                @endif

                @if ($selectedDevice->isPingOnly)
                    {{-- A ping-only device with the CPU and memory of an integration (Proxmox) is laid out like a host with an agent: the charts first, the ping is a card, no chart of it. --}}
                    @if ($selectedDevice->hasHostMetrics)
                        @livewire('device-metrics', ['selectedDeviceId' => $selectedDevice->id], key('device-metrics' . $selectedDevice->id))
                    @endif
                    @livewire('ping-monitor', ['deviceId' => $selectedDevice->id], key('ping-monitor' . $selectedDevice->id))
                    @include('partials.device.switch-ports', ['device' => $selectedDevice])
                @else
                    @livewire('device-metrics', ['selectedDeviceId' => $selectedDevice->id], key('device-metrics' . $selectedDevice->id))
                    {{-- The open ports of the host, the same card as of a ping-only device (the scan runs on another agent). --}}
                    @php $portScan = $selectedDevice->portScanState(); @endphp
                    @if ($portScan && ($portScan['result'] || $portScan['command'] || $portScan['scanner']))
                        <div class="row g-3 mt-0">
                            <div class="col-12 col-lg-6">
                                @include('partials.device.open-ports', ['portScan' => $portScan])
                            </div>
                        </div>
                    @endif
                @endif
                @endif
            </div>
            @if (!empty($selectedDevice->drives) || $diskHealth !== null)
                <div aria-labelledby="drives-tab" class="tab-pane fade {{ $activeTab === 'drives' ? 'show active' : '' }}" id="drives-tab-pane" role="tabpanel" tabindex="0">
                    @if ($activeTab === 'drives')
                    @if (!empty($selectedDevice->drives))
                    <div class="row g-3">
                        @foreach ($selectedDevice->drives as $drive)
                            <div class="col-12 col-md-6">
                                <div class="d-flex align-items-center gap-3">
                                    <i class="fas {{ ($drive['DriveType'] ?? null) == 5 ? 'fa-compact-disc' : 'fa-hdd' }} fa-2x text-body-secondary"></i>
                                    <div class="flex-grow-1 min-w-0">
                                        <div class="text-break">{{ $drive['FriendlyName'] ?? '' }} ({{ $drive['DriveLetter'] ?? '?' }})</div>
                                        @if (isset($drive['Size']) && isset($drive['PercentUsed']))
                                            <div class="progress my-1" style="height: 6px;">
                                                <div aria-label="{{ $drive['FriendlyName'] ?? $drive['DriveLetter'] ?? '' }}" aria-valuemax="100" aria-valuemin="0" aria-valuenow="{{ $drive['PercentUsed'] }}" class="progress-bar {{ $drive['PercentUsed'] > 90 ? 'bg-danger' : '' }}" role="progressbar" style="width: {{ $drive['PercentUsed'] }}%"></div>
                                            </div>
                                            <small class="text-body-secondary">
                                                {{ __(':free free of :total', ['free' => \App\Support\Bytes::format($drive['SizeRemaining'] ?? 0), 'total' => \App\Support\Bytes::format($drive['Size'])]) }}
                                            </small>
                                        @endif
                                    </div>
                                </div>
                            </div>
                        @endforeach
                    </div>
                    @endif
                    @if ($diskHealth !== null)
                        <h6 class="{{ empty($selectedDevice->drives) ? '' : 'mt-4 pt-3 border-top' }} mb-3"><i class="fas fa-heartbeat me-2 text-body-secondary"></i>{{ __('Disk health') }}</h6>
                    @if ($diskHealth['error'])
                        <x-notice icon="fas fa-heartbeat" type="warning">{{ $diskHealth['error'] }}</x-notice>
                    @endif
                    @if (count($diskHealth['disks']) > 0)
                        <div class="row g-3">
                            @foreach ($diskHealth['disks'] as $disk)
                                @php
                                    $health = $disk['Health'] ?? 'unknown';
                                    $values = array_filter([
                                        __('Temperature') => isset($disk['Temperature']) ? $disk['Temperature'] . ' °C' : null,
                                        __('Power on') => isset($disk['PowerOnHours']) ? __(':hours h (:days days)', ['hours' => number_format($disk['PowerOnHours'], 0, ',', ' '), 'days' => intdiv((int) $disk['PowerOnHours'], 24)]) : null,
                                        __('Wear') => isset($disk['WearPercent']) ? $disk['WearPercent'] . ' %' : null,
                                        __('Reallocated sectors') => $disk['Reallocated'] ?? null,
                                        __('Pending sectors') => $disk['Pending'] ?? null,
                                        __('Media errors') => $disk['MediaErrors'] ?? null,
                                    ], fn ($value) => $value !== null);
                                @endphp
                                <div class="col-12 col-md-6" wire:key="disk-{{ $loop->index }}">
                                    <div class="card h-100">
                                        <div class="card-body">
                                            <div class="d-flex align-items-start gap-3">
                                                <i class="fas {{ ($disk['MediaType'] ?? '') === 'HDD' ? 'fa-hdd' : 'fa-memory' }} fa-2x text-body-secondary"></i>
                                                <div class="flex-grow-1 min-w-0">
                                                    <div class="d-flex justify-content-between gap-2">
                                                        <span class="fw-semibold text-break">{{ $disk['Model'] ?? $disk['Device'] }}</span>
                                                        <x-badge class="align-self-start flex-shrink-0" :color="match ($health) { 'passed' => 'success', 'failed' => 'danger', 'warning' => 'warning', default => 'secondary' }" variant="subtle">
                                                            {{ match ($health) { 'passed' => __('Healthy'), 'failed' => __('Failing'), 'warning' => __('Warning'), default => __('Unknown') } }}
                                                        </x-badge>
                                                    </div>
                                                    <div class="small text-body-secondary text-break">
                                                        {{ collect([$disk['Device'] ?? null, $disk['MediaType'] ?? null, $disk['Protocol'] ?? null, isset($disk['Size']) ? \App\Support\Bytes::format($disk['Size']) : null, $disk['Serial'] ?? null])->filter()->implode(' · ') }}
                                                    </div>
                                                    @if (! empty($disk['Standby']))
                                                        <div class="small text-body-secondary mt-1"><i class="fas fa-moon me-1"></i>{{ __('Disk is asleep, showing the last known values.') }}</div>
                                                    @endif
                                                    @if ($values)
                                                        <dl class="row small mb-0 mt-2">
                                                            @foreach ($values as $label => $value)
                                                                <dt class="col-6 fw-normal text-body-secondary">{{ $label }}</dt>
                                                                <dd class="col-6 mb-1 text-end">{{ $value }}</dd>
                                                            @endforeach
                                                        </dl>
                                                    @endif
                                                </div>
                                            </div>
                                        </div>
                                    </div>
                                </div>
                            @endforeach
                        </div>
                    @elseif (! $diskHealth['error'])
                        <x-empty-state>{{ __('No disks with S.M.A.R.T. support found.') }}</x-empty-state>
                    @endif
                    <p class="small text-body-secondary mt-3 mb-0">{{ __('Checked by the agent every hour; sleeping disks are not woken up.') }}</p>
                    @endif
                    @endif
                </div>
            @endif

            @if ($hasUpdates)
                @php
                    // Lowercase search text per row, for the client-side filter.
                    $osSearch = array_map(fn ($update) => strtolower($update['Title'] ?? ''), $selectedDevice->updates);
                    $appSearch = array_map(fn ($update) => strtolower(($update['Id'] ?? '') . ' ' . ($update['Source'] ?? '')), $selectedDevice->apps_packages_updates);
                    $moduleSearch = array_map(fn ($module) => strtolower(($module['Name'] ?? '') . ' ' . ($module['Edition'] ?? '') . ' ' . ($module['User'] ?? '')), $moduleUpdates);
                    $containerSearch = array_map(fn ($container) => strtolower(($container['Name'] ?? '') . ' ' . ($container['Image'] ?? '')), $containerUpdates);
                @endphp
                <div aria-labelledby="updates-tab" class="tab-pane fade {{ $activeTab === 'updates' ? 'show active' : '' }}" id="updates-tab-pane" role="tabpanel" tabindex="0" x-data="{ search: '' }">
                    @if ($activeTab === 'updates')
                    @if ($selectedDevice->data->os_updates_error ?? null)
                        <x-notice type="warning">{{ __('The check for OS updates failed, the list may be out of date: :error', ['error' => $selectedDevice->data->os_updates_error]) }}</x-notice>
                    @endif
                    <div class="d-flex flex-wrap align-items-center gap-2 mb-3">
                        <x-search-input class="flex-grow-1 min-w-0" x-model="search" />
                        <div class="ms-auto d-flex align-items-center gap-2 flex-shrink-0">
                            {{-- Reads the updates again, installs nothing: the Proxmox node runs apt update, an agent collects its inventory (sync, agents 1.8.2+). --}}
                            @if ($selectedDevice->isPingOnly && \App\Services\ProxmoxService::enabled($selectedDevice))
                                <x-button icon="fas fa-redo" loading="refreshProxmoxPackages" wire:click="refreshProxmoxPackages" title="{{ __('Reads the updates again; nothing is installed.') }}">{{ __('Refresh') }}</x-button>
                            @elseif (! $selectedDevice->isPingOnly)
                                <x-button icon="fas fa-redo" loading="refreshAgentUpdates" wire:click="refreshAgentUpdates" :disabled="$selectedDevice->offline" title="{{ __('Reads the updates again; nothing is installed.') }}">{{ __('Refresh') }}</x-button>
                            @endif
                            @if ($updatesRunning)
                                <div style="min-width: 14rem;">@include('partials.device.command-progress', ['command' => $updatesRunning])</div>
                            @elseif ($pendingUpdates > 0 && ! $selectedDevice->isPingOnly)
                                <x-button icon="fas fa-download" tone="primary" wire:click="installAll" wire:loading.attr="disabled" wire:target="installAll" :disabled="$selectedDevice->offline">{{ __('Install all (:count)', ['count' => $pendingUpdates]) }}</x-button>
                            @endif
                        </div>
                    </div>
                    @error('update')
                        <x-notice type="danger">{{ $message }}</x-notice>
                    @enderror
                    @unless ($selectedDevice->commandTracking || $selectedDevice->isPingOnly)
                        <p class="small text-body-secondary">{{ __('Updating single packages needs agent :version or newer.', ['version' => \App\Models\Device::TRACKING_VERSION]) }}</p>
                    @endunless
                    @if (count($selectedDevice->updates) > 0)
                        <div class="mb-3" x-show="!search || @js($osSearch).some(text => text.includes(search.toLowerCase()))">
                        <div class="d-flex align-items-center justify-content-between gap-2 mb-2">
                        <h6 class="mb-0">{{ $selectedDevice->platform === 'linux' || $selectedDevice->isPingOnly ? __('Operating system (APT)') : __('Operating system (Windows Update)') }}</h6>
                        {{-- Only with something to install now: phased, held back and waiting for a restart cannot be. --}}
                        @if (count($selectedDevice->installableUpdates) > 0 && ! $selectedDevice->isPingOnly)
                        <x-button icon="fas fa-download" tone="primary" compact wire:click="installSection('os')" wire:loading.attr="disabled" :disabled="$selectedDevice->offline || $updatesRunning" title="{{ __('Install all') }}" aria-label="{{ __('Install all') }}">{{ __('Install all') }}</x-button>
                        @endif
                        </div>
                        <ul class="list-group">
                            @foreach ($selectedDevice->updates as $update)
                                @php
                                    $deferred = match ($update['Status']) {
                                        'phased' => ['icon' => 'fas fa-hourglass-half', 'label' => __('Phased'), 'title' => __('Rolled out gradually by the distribution, apt installs it later on its own.')],
                                        'restart' => ['icon' => 'fas fa-redo', 'label' => __('Waiting for a restart'), 'title' => __('Installed, the restart of the device finishes it.')],
                                        'held' => ['icon' => 'fas fa-pause-circle', 'label' => __('Held back'), 'title' => __('apt does not install it now (held, pinned, or it needs other packages to change).')],
                                        default => null,
                                    };
                                @endphp
                                <li class="list-group-item d-flex align-items-center gap-2 {{ $deferred ? 'text-body-secondary' : '' }}" wire:key="os-update-{{ $loop->index }}" x-show="!search || @js($osSearch[$loop->index]).includes(search.toLowerCase())">
                                    <span class="flex-grow-1 min-w-0 text-break">
                                        @if ($deferred)
                                            <i class="{{ $deferred['icon'] }} me-2" title="{{ $deferred['title'] }}"></i>
                                        @endif
                                        {{ $update['Title'] }}
                                        @if (($fixed = ($selectedDevice->platform === 'windows' ? $selectedDevice->cvesFixedByWindowsUpdate((string) $update['Title']) : $selectedDevice->cvesFixedByUpdate(strtok((string) $update['Title'], ' ')))) !== null)
                                            <i class="fas fa-shield-alt text-danger ms-1" title="{{ $fixed !== '' ? __('This update fixes known vulnerabilities: :cves', ['cves' => $fixed]) : __('Fixes a vulnerability') }}" aria-label="{{ __('Fixes a vulnerability') }}"></i>
                                        @endif
                                    </span>
                                    <span class="flex-shrink-0">
                                        @if ($deferred)
                                            <x-badge color="secondary" title="{{ $deferred['title'] }}" variant="subtle">{{ $deferred['label'] }}</x-badge>
                                        @else
                                            @include('partials.device.update-button', ['section' => 'os', 'index' => $loop->index, 'target' => $selectedDevice->updateTarget('os', $update), 'groupKey' => $selectedDevice->updateGroupKey('os', $update)])
                                        @endif
                                    </span>
                                </li>
                            @endforeach
                        </ul>
                        </div>
                    @endif
                    @foreach ($selectedDevice->appUpdateGroups() as $groupName => $groupRows)
                        @php
                            $groupSearch = array_merge(
                                array_map(fn ($index) => $appSearch[$index], array_keys($groupRows)),
                                $groupName === 'powershell' ? $moduleSearch : [],
                            );
                        @endphp
                        <div class="mb-3" x-show="!search || @js($groupSearch).some(text => text.includes(search.toLowerCase()))">
                        <div class="d-flex align-items-center justify-content-between gap-2 mb-2">
                        <h6 class="mb-0">{{ $groupName === 'other' ? __('Other') : \App\Models\Device::UPDATE_SECTIONS[$groupName] }}</h6>
                        <x-button icon="fas fa-download" tone="primary" compact wire:click="installSection('app', {{ \Illuminate\Support\Js::from($groupName) }})" wire:loading.attr="disabled" :disabled="$selectedDevice->offline || $updatesRunning" title="{{ __('Install all') }}" aria-label="{{ __('Install all') }}">{{ __('Install all') }}</x-button>
                        </div>
                        <ul class="list-group">
                            @foreach ($groupRows as $appIndex => $appUpdate)
                                @php
                                    $versions = collect([($appUpdate['Version'] ?? '') ?: '?', $appUpdate['Avaliable'] ?? null])->filter()->implode(' → ');
                                @endphp
                                <li class="list-group-item d-flex align-items-center gap-2" wire:key="app-update-{{ $appIndex }}" x-show="!search || @js($appSearch[$appIndex]).includes(search.toLowerCase())">
                                    <span class="flex-grow-1 min-w-0">
                                        <span class="fw-semibold text-break">{{ $appUpdate['Id'] ?? '' }}</span>
                                        @if (($fixed = $selectedDevice->cvesFixedByUpdate($appUpdate['Id'] ?? '')) !== null)
                                            <i class="fas fa-shield-alt text-danger ms-1" title="{{ $fixed !== '' ? __('This update fixes known vulnerabilities: :cves', ['cves' => $fixed]) : __('Fixes a vulnerability') }}" aria-label="{{ __('Fixes a vulnerability') }}"></i>
                                        @endif
                                        @if (! empty($appUpdate['Source']))
                                            <span class="small text-body-secondary ms-1">{{ $appUpdate['Source'] }}</span>
                                        @endif
                                        @if (($appUpdate['Scope'] ?? null) === 'user')
                                            <span class="small text-body-secondary ms-1" title="{{ __('Installed only for the logged-on user: updated in their session') }}"><i class="fas fa-user me-1"></i>{{ __('user') }}</span>
                                        @endif
                                        {{-- On phones the versions go under the name, the button keeps its place. --}}
                                        <span class="d-block d-sm-none small text-primary-emphasis">{{ $versions }}</span>
                                    </span>
                                    <span class="d-flex align-items-center gap-2 flex-shrink-0">
                                        <x-badge class="d-none d-sm-inline-flex" color="primary" variant="subtle">{{ $versions }}</x-badge>
                                        @include('partials.device.update-button', ['section' => 'app', 'index' => $appIndex, 'target' => $selectedDevice->updateTarget('app', $appUpdate), 'groupKey' => $selectedDevice->updateGroupKey('app', $appUpdate)])
                                    </span>
                                </li>
                            @endforeach
                            @if ($groupName === 'powershell')
                                @foreach ($moduleUpdates as $module)
                                    <li class="list-group-item d-flex align-items-center gap-2" wire:key="module-{{ $loop->index }}" x-show="!search || @js($moduleSearch[$loop->index]).includes(search.toLowerCase())">
                                        <span class="flex-grow-1 min-w-0">
                                            <span class="fw-semibold text-break">{{ $module['Name'] ?? '' }}</span>
                                            <span class="small text-body-secondary ms-1">{{ __('module') }} · {{ $module['Edition'] ?? '' }}</span>
                                            @if (! empty($module['User']))
                                                <span class="small text-body-secondary" title="{{ __('Installed in the user profile, the user updates it (Update-Module).') }}"><i class="fas fa-user ms-1 me-1"></i>{{ $module['User'] }}</span>
                                            @endif
                                            <span class="d-block d-sm-none small text-primary-emphasis">{{ $module['Version'] ?? '?' }} → {{ $module['Available'] ?? '?' }}</span>
                                        </span>
                                        <span class="d-flex align-items-center gap-2 flex-shrink-0">
                                            <x-badge class="d-none d-sm-inline-flex" color="primary" variant="subtle">{{ $module['Version'] ?? '?' }} → {{ $module['Available'] ?? '?' }}</x-badge>
                                            @include('partials.device.update-button', ['section' => 'module', 'index' => $loop->index, 'target' => $selectedDevice->updateTarget('module', $module), 'groupKey' => 'powershell'])
                                        </span>
                                    </li>
                                @endforeach
                            @endif
                        </ul>
                        </div>
                    @endforeach
                    @if (count($containerUpdates) > 0)
                        <div class="mb-3" x-show="!search || @js($containerSearch).some(text => text.includes(search.toLowerCase()))">
                        <div class="d-flex align-items-center justify-content-between gap-2 mb-2">
                        <h6 class="mb-0">{{ __('Docker') }}</h6>
                        @if ($selectedDevice->dockerActionsOn)
                        <x-button icon="fas fa-download" tone="primary" compact wire:click="installSection('docker')" wire:loading.attr="disabled" :disabled="$selectedDevice->offline || $updatesRunning" title="{{ __('Install all') }}" aria-label="{{ __('Install all') }}">{{ __('Install all') }}</x-button>
                        @endif
                        </div>
                        <ul class="list-group">
                            @foreach ($containerUpdates as $containerIndex => $container)
                                {{-- The Pull button only when docker_actions is on in the approved config (agents 1.47.0+). Otherwise the owner pulls the image and recreates the container. --}}
                                <li class="list-group-item d-flex align-items-center gap-2" wire:key="container-update-{{ $containerIndex }}" x-show="!search || @js($containerSearch[$containerIndex]).includes(search.toLowerCase())">
                                    <span class="flex-grow-1 min-w-0">
                                        <span class="fw-semibold text-break">{{ $container['Name'] ?? '' }}</span>
                                        <span class="small text-body-secondary ms-1">{{ $container['Image'] ?? '' }}</span>
                                    </span>
                                    <span class="d-flex align-items-center gap-2 flex-shrink-0">
                                        {{-- The same states as a row of the updates: Queued, Installing, Done (its pullContainerImage, also from Install all). --}}
                                        @php
                                            $pull = $selectedDevice->dockerActionsOn ? $selectedDevice->pullCommandOf($container['Image'] ?? '') : null;
                                            $recreate = $pull && ! $pull->active && $pull->status === 'succeeded' ? $selectedDevice->recreateCommandOf($container['Name'] ?? '') : null;
                                            $busy = ($pull && $pull->active) || ($recreate && $recreate->active);
                                            // The blue text only where no button is shown: the button says the same.
                                            $actionButton = $selectedDevice->dockerActionsOn && ! $busy;
                                        @endphp
                                        @unless ($actionButton)
                                            @unless ($busy)
                                                <x-status-label icon="fas fa-arrow-up" tone="info" title="{{ __('A newer image is published for this tag in the registry. Install pulls it and recreates the container.') }}">{{ __('Image update available') }}</x-status-label>
                                            @endunless
                                        @endunless
                                        {{-- The agent has one queue for all updates: a task that waits for the ones before it says so ("Waiting for ...") and is Queued, like the other rows. --}}
                                        @php
                                            $pullWaits = $pull && $pull->active && ($pull->status !== 'running' || str_starts_with((string) $pull->displayMessage, 'Waiting'));
                                            $recreateWaits = $recreate && $recreate->active && ($recreate->status !== 'running' || str_starts_with((string) $recreate->displayMessage, 'Waiting'));
                                        @endphp
                                        @if ($pullWaits || ($recreateWaits && ! ($pull && $pull->active)))
                                            <x-status-label icon="far fa-clock" title="{{ ($pullWaits ? $pull : $recreate)->label }} · {{ ($pullWaits ? $pull : $recreate)->statusLabel }}">{{ __('Queued') }}</x-status-label>
                                        @elseif ($pull && $pull->active)
                                            <x-status-label spinner title="{{ $pull->label }} · {{ $pull->displayMessage ?: __('Installing now') }}" tone="primary">{{ __('Installing') }}</x-status-label>
                                        @elseif ($recreate && $recreate->active)
                                            <x-status-label spinner title="{{ $recreate->label }} · {{ $recreate->statusLabel }}" tone="primary">{{ __('Recreating') }}</x-status-label>
                                        @else
                                            @if ($pull && $pull->status === 'succeeded')
                                                {{-- The image is on the device, the container still runs the old one (the recreation failed or is yet to come): Install only recreates. --}}
                                                <x-status-label icon="fas fa-redo" title="{{ __('The image is pulled. The container runs the old image until it is recreated.') }}" tone="warning">{{ __('Pulled, recreate pending') }}</x-status-label>
                                            @endif
                                            @if ($selectedDevice->dockerActionsOn)
                                                <x-button icon="fas fa-download" tone="primary" compact class="text-nowrap" title="{{ __('Pulls the newer image (unless it is on the device already) and recreates the container on it.') }}" aria-label="{{ __('Install') }}"
                                                    wire:click="installContainer({{ \Illuminate\Support\Js::from($container['Name'] ?? '') }}, {{ \Illuminate\Support\Js::from($container['Image'] ?? '') }})" wire:loading.attr="disabled" :disabled="$selectedDevice->offline">{{ __('Install') }}</x-button>
                                            @endif
                                        @endif
                                    </span>
                                </li>
                            @endforeach
                        </ul>
                        </div>
                    @endif
                    @endif
                </div>
            @endif

            @if (count($selectedDevice->networks) > 0)
                <div aria-labelledby="networks-tab" class="tab-pane fade {{ $activeTab === 'networks' ? 'show active' : '' }}" id="networks-tab-pane" role="tabpanel" tabindex="0">
                    @if ($activeTab === 'networks')
                    <ul class="list-group">
                        @if (\App\Models\Device::isPublicIp($selectedDevice->public_ip))
                            <x-list-row icon="fas fa-globe" tone="primary" :title="__('Public address')" :subtitle="__('The address the device reaches the server from, behind NAT the one of its router.')">
                                <div class="small font-monospace text-break">{{ $selectedDevice->public_ip }}</div>
                            </x-list-row>
                        @endif
                        @foreach (\App\Models\Device::sortNetworks($selectedDevice->networks) as $network)
                            @php $type = \App\Models\Device::NETWORK_TYPES[$network['Type']]; @endphp
                            <x-list-row :class="$network['Connected'] ? '' : 'text-body-secondary'" :icon="$type['icon']" :icon-title="__($type['label'])" :subtitle="$network['Description'] && $network['Description'] !== $network['Name'] ? $network['Description'] : null" :tone="$network['Connected'] ? 'primary' : null" wire:key="network-{{ $loop->index }}">
                                {{-- Name and type in one line that wraps; the state is on the right of the row. --}}
                                <x-slot:title>
                                    <div class="d-flex flex-wrap align-items-center column-gap-2 row-gap-1">
                                        <span class="fw-semibold text-break">{{ $network['Name'] }}</span>
                                        <x-badge color="secondary" size="sm" variant="subtle">{{ __($type['label']) }}</x-badge>
                                    </div>
                                </x-slot:title>
                                @foreach ($network['IPAddresses'] as $ipAddress)
                                    <div class="small text-body-secondary">
                                        <span class="font-monospace text-break">{{ $ipAddress }}</span>
                                        @if (\App\Models\Device::isPublicIp($ipAddress))
                                            <x-badge class="ms-1" color="primary" size="sm" variant="subtle" title="{{ __('Reachable from the internet') }}">{{ __('Public') }}</x-badge>
                                        @endif
                                    </div>
                                @endforeach
                                @if ($network['Mac'])
                                    <x-mac :mac="$network['Mac']" class="d-block small text-body-secondary" title="{{ __('MAC address') }}" />
                                @endif
                                {{-- On phones only the icon (its text in the tooltip). --}}
                                <x-slot:actions>
                                    <x-status-label compact :icon="$network['Connected'] ? 'fas fa-check-circle' : 'fas fa-times-circle'" :tone="$network['Connected'] ? 'success' : 'muted'"
                                        title="{{ $network['Connected'] ? __('Connected') : __('Disconnected') }}{{ $network['Status'] ? ' · ' . $network['Status'] : '' }}">{{ $network['Connected'] ? __('Connected') : __('Disconnected') }}</x-status-label>
                                </x-slot:actions>
                            </x-list-row>
                        @endforeach
                    </ul>
                    @endif
                </div>
            @endif

            @if (count($services) > 0)
                <div aria-labelledby="services-tab" class="tab-pane fade {{ $activeTab === 'services' ? 'show active' : '' }}" id="services-tab-pane" role="tabpanel" tabindex="0" x-data="{ search: '' }">
                    @if ($activeTab === 'services')
                    <div class="d-flex flex-wrap align-items-center gap-2 mb-3">
                        <x-search-input x-model="search" />
                        <span class="small text-body-secondary ms-auto">{{ __(':running running, :other not running', ['running' => count($services) - $failedServices, 'other' => $failedServices]) }}</span>
                    </div>
                    <div class="table-responsive">
                        <table class="table table-sm align-middle mb-0">
                            <thead>
                                <tr>
                                    <th>{{ __('Service') }}</th>
                                    <th class="d-none d-md-table-cell">{{ __('Description') }}</th>
                                    <th class="text-end">{{ __('State') }}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @foreach ($services as $service)
                                    @php
                                        $state = $service['State'] ?? 'unknown';
                                        $search = strtolower(($service['Name'] ?? '') . ' ' . ($service['DisplayName'] ?? ''));
                                    @endphp
                                    <tr wire:key="service-{{ $loop->index }}" x-show="!search || @js($search).includes(search.toLowerCase())">
                                        <td class="text-break">
                                            <span class="fw-semibold">{{ $service['Name'] ?? '' }}</span>
                                            <div class="small text-body-secondary d-md-none">{{ $service['DisplayName'] ?? '' }}</div>
                                        </td>
                                        <td class="d-none d-md-table-cell text-body-secondary">{{ $service['DisplayName'] ?? '' }}</td>
                                        <td class="text-end text-nowrap">
                                            <x-badge :color="$state === 'running' ? 'success' : ($state === 'failed' ? 'danger' : 'warning')" variant="subtle">
                                                {{ __(ucfirst($state)) }}
                                            </x-badge>
                                        </td>
                                    </tr>
                                @endforeach
                            </tbody>
                        </table>
                    </div>
                    @endif
                </div>
            @endif

            @if ($docker !== null)
                <div aria-labelledby="docker-tab" class="tab-pane fade {{ $activeTab === 'docker' ? 'show active' : '' }}" id="docker-tab-pane" role="tabpanel" tabindex="0" x-data="{ search: '' }">
                    @if ($activeTab === 'docker')
                    @if ($docker['error'])
                        <x-notice icon="fab fa-docker" type="warning">{{ __('Docker is installed but the agent cannot read the containers: :error', ['error' => $docker['error']]) }}</x-notice>
                    @endif
                    @if (count($docker['containers']) > 0)
                        <x-search-input class="mb-3" x-model="search" />
                        <div class="table-responsive">
                            <table class="table table-sm align-middle mb-0">
                                <thead>
                                    <tr>
                                        <th>{{ __('Container') }}</th>
                                        {{-- The columns that are as wide as their content (1%): the free room is the container's. --}}
                                        <th class="d-none d-lg-table-cell text-nowrap" style="width: 1%">{{ __('Ports') }}</th>
                                        <th class="d-none d-md-table-cell text-nowrap" style="width: 1%">{{ __('Last 12 hours') }}</th>
                                        <th class="text-end">{{ __('State') }}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @php
                                        $logImages = \App\Support\SecurityScanner::policy()['sources']['docker.logs'] ?? [];
                                    @endphp
                                    @foreach (collect($docker['containers'])->sortBy(fn ($c) => mb_strtolower($c['Name'] ?? '')) as $container)
                                        @php
                                            $state = $container['State'] ?? 'unknown';
                                            $color = match (true) {
                                                $state === 'running' && ($container['Health'] ?? null) === 'unhealthy' => 'danger',
                                                $state === 'running' => 'success',
                                                in_array($state, ['restarting', 'paused'], true) => 'warning',
                                                $state === 'dead' => 'danger',
                                                default => 'secondary',
                                            };
                                            $published = \App\Services\DockerPortsService::published($container['Ports'] ?? '');
                                            $beats = $containerBeats[$container['Name'] ?? ''] ?? [];
                                            $icons = \App\Services\DockerIconService::urls((string) ($container['Image'] ?? ''));
                                        @endphp
                                        <tr wire:key="container-{{ $loop->index }}" x-show="!search || @js(strtolower(($container['Name'] ?? '') . ' ' . ($container['Image'] ?? '') . ' ' . implode(' ', $published) . ' ' . $state)).includes(search.toLowerCase())">
                                            <td class="text-break">
                                                <div class="d-flex align-items-center gap-2">
                                                    <span class="flex-shrink-0 d-inline-flex align-items-center justify-content-center" style="width: 1.75rem; height: 1.75rem;">
                                                        {{-- The icon is a stored file (DockerIconService checks it), so it is rendered as it is: no script and no state that a refresh of the table (morph) would reset. Without one, the Docker icon. --}}
                                                        @if ($icons !== [])
                                                            <img src="{{ $icons[0] }}" alt="" width="28" height="28" style="object-fit: contain;">
                                                        @else
                                                            <i class="fab fa-docker text-body-secondary fa-lg"></i>
                                                        @endif
                                                    </span>
                                                    <div class="min-w-0">
                                                        <span class="fw-semibold">{{ $container['Name'] ?? '' }}</span>
                                                        @if (\App\Support\SecurityParsers::readsImage($logImages, (string) ($container['Image'] ?? '')))
                                                            <i class="fas fa-file-alt text-body-secondary ms-1" title="{{ __('The log of this container is read and parsed for events') }}"></i>
                                                        @endif
                                                        <div class="small text-body-secondary">{{ $container['Image'] ?? '' }}
                                                            @if (($container['ImageUpdate'] ?? null) === true)
                                                                <i class="fas fa-arrow-up text-info ms-1" title="{{ __('Image update available') }}: {{ __('A newer image is published for this tag in the registry. Install pulls it and recreates the container.') }}" aria-label="{{ __('Image update available') }}"></i>
                                                            @endif
                                                        </div>
                                                    </div>
                                                </div>
                                            </td>
                                            <td class="d-none d-lg-table-cell small text-body-secondary text-nowrap">{{ implode(', ', $published) }}</td>
                                            <td class="d-none d-md-table-cell">
                                                @if ($beats !== [])
                                                    <div class="ping-beats ping-beats-xs" role="img" aria-label="{{ __('Last 12 hours') }}">
                                                        @foreach ($beats as $beat)
                                                            <span class="ping-beat {{ $beat['state'] === 'up' ? 'is-up' : ($beat['state'] === 'down' ? 'is-down' : '') }}"
                                                                title="{{ $beat['from']->format('H:i') }}–{{ $beat['to']->format('H:i') }} · {{ match ($beat['state']) {
                                                                    'up' => __('Running'),
                                                                    'down' => __('Not running').' '.collect($beat['down'])->map(fn ($gap) => $gap['from']->format('H:i').'–'.$gap['to']->format('H:i').' '.__(ucfirst($gap['state'])))->implode(', '),
                                                                    default => __('No data'),
                                                                } }}"></span>
                                                        @endforeach
                                                    </div>
                                                @endif
                                            </td>
                                            <td class="text-end">
                                                <x-badge :color="$color" variant="subtle">{{ ($container['Health'] ?? null) === 'unhealthy' ? __('Unhealthy') : __(ucfirst($state)) }}</x-badge>
                                                <div class="small text-body-secondary text-nowrap">{{ $container['Status'] ?? '' }}</div>
                                            </td>
                                        </tr>
                                    @endforeach
                                </tbody>
                            </table>
                        </div>
                    @elseif (! $docker['error'])
                        <x-empty-state>{{ __('No containers.') }}</x-empty-state>
                    @endif
                    @endif
                </div>
            @endif

            @if ($scriptRuns->isNotEmpty())
                <div aria-labelledby="scripts-tab" class="tab-pane fade {{ $activeTab === 'scripts' ? 'show active' : '' }}" id="scripts-tab-pane" role="tabpanel" tabindex="0">
                    @if ($activeTab === 'scripts')
                    @livewire('script-run.data-table', ['deviceId' => $selectedDevice->id], key('device-script-runs-'.$selectedDevice->id))
                    @unless ($selectedDevice->scriptsEnabled)
                        <p class="small text-body-secondary mt-3 mb-0">{{ __('Remediation scripts are disabled on this device.') }}</p>
                    @endunless
                    @endif
                </div>
            @endif

            @if ($hasSecurity || $securityFindings->isNotEmpty())
                <div aria-labelledby="security-tab" class="tab-pane fade {{ $activeTab === 'security' ? 'show active' : '' }}" id="security-tab-pane" role="tabpanel" tabindex="0">
                    @if ($activeTab === 'security')
                    @livewire('device-security', ['deviceId' => $selectedDevice->id], key('device-security-'.$selectedDevice->id))
                    @endif
                </div>
            @endif

                <div aria-labelledby="history-tab" class="tab-pane fade {{ $activeTab === 'history' ? 'show active' : '' }}" id="history-tab-pane" role="tabpanel" tabindex="0">
                    @if ($activeTab === 'history')
                    {{-- Parsed from the audit log (App\Support\Audit): commands with their status, other actions as they were logged. --}}
                    @if ($history->isEmpty())
                        <x-empty-state>{{ __('Nothing done with the device yet.') }}</x-empty-state>
                    @else
                    <div class="table-responsive">
                        <table class="table table-sm align-middle mb-0">
                            <thead>
                                <tr>
                                    <th>{{ __('Action') }}</th>
                                    <th>{{ __('Status') }}</th>
                                    <th class="d-none d-md-table-cell">{{ __('Issued by') }}</th>
                                    <th class="d-none d-sm-table-cell">{{ __('Duration') }}</th>
                                    <th class="text-end">{{ __('Issued') }}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @foreach ($history as ['activity' => $activity, 'command' => $command])
                                    @php
                                        $action = $activity->data['action'] ?? null;
                                        $icon = $command?->icon ?? match ($action) {
                                            'cancel' => 'fas fa-ban',
                                            'rename' => 'fas fa-pen',
                                            'tags' => 'fas fa-tags',
                                            'delete' => 'fas fa-trash',
                                            'create' => 'fas fa-plus',
                                            'reset-key' => 'fas fa-key',
                                            'settings' => 'fas fa-sliders-h',
                                            'alerts' => 'far fa-bell',
                                            'dismiss' => 'fas fa-eye-slash',
                                            'acknowledge', 'reopen' => 'fas fa-shield-alt',
                                            'command' => 'fas fa-terminal',
                                            default => 'fas fa-history',
                                        };
                                        $relayId = $activity->data['relay'] ?? ($command && $command->device_id !== $selectedDevice->id ? $command->device_id : null);
                                    @endphp
                                    <tr wire:key="history-{{ $activity->id }}">
                                        <td class="text-break" style="min-width: 9rem;">
                                            <i class="{{ $icon }} fa-fw text-body-secondary me-1"></i>{{ $command?->label ?? $activity->lang_text }}
                                            @if ($relayId && $command)
                                                <div class="small text-body-secondary">{{ __('through :relay', ['relay' => $command->device?->displayName ?? '?']) }}</div>
                                            @endif
                                        </td>
                                        <td>
                                            @if ($command?->active)
                                                <div style="min-width: 10rem; max-width: 22rem;" title="{{ $command->displayMessage }}">@include('partials.device.command-progress', ['command' => $command, 'compact' => true])</div>
                                            @elseif ($command)
                                                <x-badge :color="$command->statusColor" size="sm" variant="subtle" :title="$command->statusHint">{{ $command->statusLabel }}</x-badge>
                                                @if ($command->resultNote)
                                                    <div class="small text-body-secondary text-break">{{ $command->resultNote }}</div>
                                                @endif
                                            @else
                                                <span class="small text-body-secondary">—</span>
                                            @endif
                                        </td>
                                        <td class="d-none d-md-table-cell small text-body-secondary">{{ $activity->actor?->name ?? __('System') }}</td>
                                        <td class="d-none d-sm-table-cell small text-body-secondary text-nowrap">{{ $command?->duration ?? '—' }}</td>
                                        <td class="text-end small text-nowrap" title="{{ $activity->created_at }}{{ $command?->finished_at ? ' → ' . $command->finished_at : '' }}">{{ $activity->created_at->diffForHumans() }}</td>
                                    </tr>
                                @endforeach
                            </tbody>
                        </table>
                    </div>
                    @endif
                    @endif
                </div>
            @unless ($selectedDevice->isPingOnly)
            <div aria-labelledby="agent-tab" class="tab-pane fade {{ $activeTab === 'agent' ? 'show active' : '' }}" id="agent-tab-pane" role="tabpanel" tabindex="0">
                @if ($activeTab === 'agent')
                @php
                    $lastReport = $selectedDevice->last_http_at ?? $selectedDevice->updated_at;
                    // Three cards: what runs, how it talks to the server, how the talk is protected.
                    $row = 'd-flex justify-content-between align-items-center gap-3 py-2 border-top';
                @endphp
                <div class="row g-3">
                    <div class="col-12 col-md-6">
                        <div class="card card-body h-100">
                            <x-card-header icon="fas fa-robot" tone="primary" :title="__('Agent')" />
                            <div class="{{ $row }}">
                                <span class="small text-body-secondary">{{ __('Version') }}</span>
                                <span class="d-flex align-items-center gap-2">
                                    <span class="fw-semibold">{{ $selectedDevice->agentVersion ?? __('unknown') }}</span>
                                    @if ($selectedDevice->agentOutdated)
                                        <x-badge color="warning" size="sm" variant="subtle">{{ __('Newer: :version', ['version' => \App\Support\AgentScript::version()]) }}</x-badge>
                                    @else
                                        <x-badge color="success" size="sm" variant="subtle">{{ __('Up to date') }}</x-badge>
                                    @endif
                                </span>
                            </div>
                            <div class="{{ $row }}">
                                <span class="small text-body-secondary">{{ __('Command progress') }}</span>
                                @if ($selectedDevice->commandTracking)
                                    <x-badge color="success" size="sm" variant="subtle">{{ __('Reported') }}</x-badge>
                                @else
                                    <x-badge color="secondary" size="sm" variant="subtle">{{ __('Needs :version', ['version' => \App\Models\Device::TRACKING_VERSION]) }}</x-badge>
                                @endif
                            </div>
                        </div>
                    </div>

                    <div class="col-12 col-md-6">
                        <div class="card card-body h-100">
                            <x-card-header icon="fas fa-plug" :tone="$selectedDevice->connectedViaWebsocket || $selectedDevice->connectedViaApi ? 'success' : null" :title="__('Connection')" />
                            <div class="{{ $row }}">
                                <span>
                                    <span class="small text-body-secondary d-block">WebSocket</span>
                                    <span class="small text-body-secondary text-nowrap">{{ $selectedDevice->last_ws_at ? __('Heartbeat :time', ['time' => $selectedDevice->last_ws_at->diffForHumans()]) : __('Never connected') }}</span>
                                </span>
                                <x-badge :color="$selectedDevice->connectedViaWebsocket ? 'success' : 'secondary'" icon="fas fa-bolt" size="sm" variant="subtle">{{ $selectedDevice->connectedViaWebsocket ? __('Connected') : __('Not connected') }}</x-badge>
                            </div>
                            <div class="{{ $row }}">
                                <span>
                                    <span class="small text-body-secondary d-block">REST API</span>
                                    <span class="small text-body-secondary text-nowrap">{{ __('Report :time', ['time' => $lastReport->diffForHumans()]) }}</span>
                                </span>
                                <x-badge :color="$selectedDevice->connectedViaApi ? 'success' : 'secondary'" icon="fas fa-exchange-alt" size="sm" variant="subtle">{{ $selectedDevice->connectedViaApi ? __('Reporting') : __('Inactive') }}</x-badge>
                            </div>
                        </div>
                    </div>

                    @php $features = $selectedDevice->features; @endphp
                    <div class="col-12">
                        <div class="card card-body">
                            <x-card-header icon="fas fa-sliders-h" tone="primary" :title="__('Features')">
                                <span class="small text-body-secondary">{{ __(':on of :count on', ['on' => collect($features)->where('on', true)->count(), 'count' => count($features)]) }}</span>
                            </x-card-header>
                            @foreach ($features as $feature)
                                <div class="{{ $row }}" wire:key="feature-{{ $feature['key'] }}">
                                    <span class="min-w-0">
                                        <span class="d-block">{{ $feature['label'] }}</span>
                                        <span class="small text-body-secondary d-block">{{ $feature['description'] }}@if ($feature['setting']) <code class="small ms-1">{{ $feature['setting'] }}</code>@endif</span>
                                    </span>
                                    <span class="d-flex align-items-center gap-2 text-nowrap">
                                        @if ($feature['detail'])
                                            <span class="small text-body-secondary">{{ $feature['detail'] }}</span>
                                        @endif
                                        <x-badge :color="$feature['on'] ? 'success' : 'secondary'" size="sm" variant="subtle">{{ $feature['on'] ? __('On') : __('Off') }}</x-badge>
                                    </span>
                                </div>
                            @endforeach
                            <div class="small text-body-secondary border-top pt-2">{{ __('Read only. Features with a key are set on the device itself in config.json (or with the install parameters); the portal cannot change them.') }}</div>
                        </div>
                    </div>

                    <div class="col-12">
                        <div class="card card-body h-100">
                            <x-card-header :icon="$selectedDevice->signsRequests ? 'fas fa-lock' : 'fas fa-unlock'" :tone="$selectedDevice->signsRequests ? 'success' : 'warning'" :title="__('Security')">
                                @can('is-system-admin')
                                    @if ($selectedDevice->signsRequests)
                                        <x-button icon="fas fa-undo" class="ms-auto text-nowrap" title="{{ __('The agent registers a new key with its next request, e.g. after it was reinstalled with a new key.') }}" wire:click="resetDeviceKey" wire:confirm="{{ __('Reset the device key? Until the agent registers a key again, the device only gets the agent update.') }}">{{ __('Reset device key') }}</x-button>
                                    @endif
                                @endcan
                            </x-card-header>
                            <div class="{{ $row }}">
                                <span class="small text-body-secondary">{{ __('Signing') }}</span>
                                @if ($selectedDevice->signsRequests)
                                    <x-badge color="success" icon="fas fa-lock" size="sm" variant="subtle">{{ __('Signed') }}</x-badge>
                                @else
                                    <x-badge color="warning" icon="fas fa-unlock" size="sm" variant="subtle">{{ __('Unsigned agent') }}</x-badge>
                                @endif
                            </div>
                            @if ($selectedDevice->signsRequests)
                                @if ($selectedDevice->key_registered_at)
                                    <div class="{{ $row }}">
                                        <span class="small text-body-secondary">{{ __('Key registered') }}</span>
                                        <span class="small" title="{{ $selectedDevice->key_registered_at }}">{{ $selectedDevice->key_registered_at->diffForHumans() }}</span>
                                    </div>
                                @endif
                                <div class="{{ $row }} flex-wrap">
                                    <span class="small text-body-secondary">{{ __('Device key fingerprint') }}</span>
                                    <code class="small text-break">{{ \App\Support\Signing::fingerprint($selectedDevice->public_key) }}</code>
                                </div>
                            @else
                                <div class="small text-body-secondary py-2 border-top">{{ __('The agent does not sign its communication (older than 1.7.0): only the agent update can be sent to it.') }}</div>
                            @endif
                        </div>
                    </div>
                </div>
                @endif
            </div>
            @endunless
        </div>
    </div>
</div>
