<x-dynamic-component :component="$layout">
	<div class="container">
		<x-boilerplate::breadcrumb class="hide-mobile mb-2" :items="[route('system.setting.index') => __('System'), '' => __('Jobs')]" />
		<div class="page-header">
			<h1>{{ __("Jobs") }}</h1>
			<form method="POST" action="{{ route('system.jobs.clear') }}" onsubmit="return confirm('{{ __('Do you really want to clear all jobs?') }}')">
				@csrf
				<button type="submit" class="btn btn-danger">
					<i class="me-1 fas fa-trash"></i>
					<span>{{ __('Clear jobs') }}</span>
				</button>
			</form>
		</div>

		<div class="page-header mb-2">
			<h2 class="h6 fw-semibold mb-0">{{ __('Start job') }}</h2>
		</div>
		<div class="">
			@foreach ($jobs_classes as $job)
				<x-form::button class="btn-primary" group-class="mb-3"
					onclick="Livewire.dispatch('openModal', {livewireComponents: 'job.form', title:  '{{ $job }}', parameters: {job: '{{ $job }}'}})">{{ $job }}</x-form::button>
			@endforeach
		</div>

		<div class="page-header mb-2 mt-4">
			<h2 class="h6 fw-semibold mb-0">{{ __("Waiting") }} <span class="badge text-bg-secondary">{{ $waiting_count }}</span></h2>
			<form method="POST" action="{{ route('system.jobs.stop') }}" onsubmit="return confirm('{{ __('Do you really want to stop all waiting jobs?') }}')">
				@csrf
				<button type="submit" class="btn btn-warning btn-sm">
					<i class="me-1 fas fa-stop"></i>
					<span>{{ __('Stop jobs') }}</span>
				</button>
			</form>
		</div>
		@if ($queue_driver === 'database')
			@livewire('job.data-table', [], key('data-table'))
		@elseif ($queue_driver === 'redis')
			<div class="table-responsive">
				<table class="table table-sm align-middle">
					<thead><tr><th>{{ __('Queue') }}</th><th>{{ __('Name') }}</th><th>{{ __('State') }}</th><th>{{ __('Available At') }}</th></tr></thead>
					<tbody>
						@forelse ($queue_jobs as $queued)
							<tr>
								<td>{{ $queued['queue'] }}</td>
								<td class="text-break">{{ $queued['name'] }}</td>
								<td>{{ __(ucfirst($queued['state'])) }}</td>
								<td>{{ $queued['available_at'] ? \Illuminate\Support\Carbon::createFromTimestamp($queued['available_at'])->format('Y-m-d H:i:s') : '' }}</td>
							</tr>
						@empty
							<tr><td colspan="4" class="text-center text-body-secondary">{{ __('No waiting jobs') }}</td></tr>
						@endforelse
					</tbody>
				</table>
			</div>
		@else
			<p class="text-body-secondary small">{{ __('The queue driver (:driver) cannot list its jobs, only count them.', ['driver' => $queue_driver]) }}</p>
		@endif

		<div class="page-header mb-2 mt-4">
			<h2 class="h6 fw-semibold mb-0">{{ __("Failed") }} <span class="badge text-bg-secondary">{{ $failed_count }}</span></h2>
			<form method="POST" action="{{ route('system.jobs.rerun') }}" onsubmit="return confirm('{{ __('Do you really want to rerun all failed jobs?') }}')">
				@csrf
				<button type="submit" class="btn btn-success btn-sm">
					<i class="me-1 fas fa-redo"></i>
					<span>{{ __('Rerun jobs') }}</span>
				</button>
			</form>
		</div>
        @livewire('job.data-table', ['failed' => true], key('data-table'))
	</div>
</x-dynamic-component>
