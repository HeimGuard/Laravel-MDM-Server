{{-- What a tab of the device shows until the server renders it: the tab is switched in the browser at once, its content comes
     with the next request. A pane that was shown before keeps its old content instead (resources/js/tabs-state.js). --}}
<div class="text-center py-5" data-tab-placeholder>
    <div class="spinner-border text-body-secondary" role="status"><span class="visually-hidden">{{ __('Loading…') }}</span></div>
</div>
