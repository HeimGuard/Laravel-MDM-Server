<form wire:submit="save">
    <div class="row g-3">
        <div class="col-12 small text-body-secondary">{{ __('The server reads this Proxmox VE host over its API (HTTPS, port 8006): CPU, memory, storage, disks, available updates and the system tasks. Create an API token for it (Datacenter > Permissions > API Tokens) with the role PVEAuditor and, to refresh the package list from here, Sys.Modify. The server has to reach the host.') }}</div>
        <div class="col-12">
            <label class="form-label" for="proxmox-settings-token">{{ __('API token id') }}</label>
            <input autocomplete="off" class="form-control @error('tokenId') is-invalid @enderror" id="proxmox-settings-token" placeholder="mdm@pve!monitor" type="text" wire:model="tokenId">
            @error('tokenId') <div class="invalid-feedback">{{ $message }}</div> @enderror
        </div>
        <div class="col-12">
            <label class="form-label" for="proxmox-settings-secret">{{ __('Secret') }}</label>
            <input autocomplete="new-password" class="form-control @error('secret') is-invalid @enderror" id="proxmox-settings-secret" placeholder="{{ $hasSecret ? __('Leave empty to keep it') : '' }}" type="password" wire:model="secret">
            @error('secret') <div class="invalid-feedback">{{ $message }}</div> @enderror
        </div>
        <div class="col-6">
            <label class="form-label" for="proxmox-settings-port">{{ __('Port') }}</label>
            <input class="form-control @error('port') is-invalid @enderror" id="proxmox-settings-port" max="65535" min="1" type="number" wire:model="port">
            @error('port') <div class="invalid-feedback">{{ $message }}</div> @enderror
        </div>
        <div class="col-6 d-flex align-items-end">
            <div class="form-check mb-2">
                <input class="form-check-input" id="proxmox-settings-verify" type="checkbox" wire:model="verify">
                <label class="form-check-label" for="proxmox-settings-verify">{{ __('Check the certificate') }}</label>
            </div>
        </div>
        @if (count($nodes) > 1)
            <div class="col-12">
                <label class="form-label" for="proxmox-settings-node">{{ __('This device is the node') }}</label>
                <select class="form-select" id="proxmox-settings-node" wire:model="node">
                    <option value="">{{ __('The first one') }}</option>
                    @foreach ($nodes as $name)
                        <option value="{{ $name }}">{{ $name }}</option>
                    @endforeach
                </select>
                <div class="form-text">{{ __('The cluster has several nodes: the charts, the drives and the updates of this device are the ones of this node.') }}</div>
            </div>
        @endif
        <div class="col-12 small text-body-secondary">{{ __('Proxmox has a self-signed certificate by default: leave the check off until it has a valid one. The secret is stored encrypted and never shown again. Leave the token id empty to stop reading this host.') }}</div>
    </div>
    <div class="d-flex justify-content-end gap-2 border-top pt-3 mt-4">
        <button class="btn btn-light" type="button" wire:click="$dispatch('closeModal')">{{ __('Cancel') }}</button>
        <button class="btn btn-primary" type="submit">{{ __('Save') }}</button>
    </div>
</form>
