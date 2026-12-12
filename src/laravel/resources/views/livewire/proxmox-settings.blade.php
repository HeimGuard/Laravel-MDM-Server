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
        <div class="col-12 small text-body-secondary">{{ __('Proxmox has a self-signed certificate by default: leave the check off until it has a valid one. The secret is stored encrypted and never shown again. Leave the token id empty to stop reading this host.') }}</div>
        <div class="col-12 border-top pt-3">
            <div class="fw-semibold">{{ __('Upgrade of the packages (SSH)') }}</div>
            <div class="small text-body-secondary">{{ __('The Proxmox API cannot upgrade packages, so the server does it over SSH (apt-get dist-upgrade). Make a key here and add the public key to authorized_keys of the host; the private key never leaves the server. The host key is trusted at the first connection and pinned.') }}</div>
        </div>
        <div class="col-8">
            <label class="form-label" for="proxmox-settings-ssh-user">{{ __('SSH user') }}</label>
            <input autocomplete="off" class="form-control @error('sshUser') is-invalid @enderror" id="proxmox-settings-ssh-user" type="text" wire:model="sshUser">
            @error('sshUser') <div class="invalid-feedback">{{ $message }}</div> @enderror
        </div>
        <div class="col-4">
            <label class="form-label" for="proxmox-settings-ssh-port">{{ __('SSH port') }}</label>
            <input class="form-control @error('sshPort') is-invalid @enderror" id="proxmox-settings-ssh-port" max="65535" min="1" type="number" wire:model="sshPort">
            @error('sshPort') <div class="invalid-feedback">{{ $message }}</div> @enderror
        </div>
        @if ($publicKey !== '')
            <div class="col-12">
                <label class="form-label" for="proxmox-settings-ssh-public">{{ __('Public key (add it to authorized_keys)') }}</label>
                <textarea class="form-control font-monospace small" id="proxmox-settings-ssh-public" readonly rows="3" x-on:focus="$el.select()">{{ $publicKey }}</textarea>
                <div class="form-text">{{ $hostKey !== '' ? __('Host key: :key', ['key' => $hostKey]) : __('The host key is trusted at the first connection.') }}</div>
            </div>
            <div class="col-12 d-flex flex-wrap gap-2">
                <button class="btn btn-sm btn-light" type="button" wire:click="generateKey" wire:confirm="{{ __('Make a new key? The old one stops working.') }}">{{ __('Make a new key') }}</button>
                @if ($hostKey !== '')
                    <button class="btn btn-sm btn-light" type="button" wire:click="forgetHostKey" wire:confirm="{{ __('Trust the host key again at the next connection?') }}">{{ __('Forget the host key') }}</button>
                @endif
                <button class="btn btn-sm btn-light text-danger" type="button" wire:click="removeKey" wire:confirm="{{ __('Remove the key?') }}">{{ __('Remove the key') }}</button>
            </div>
        @else
            <div class="col-12"><button class="btn btn-sm btn-light" type="button" wire:click="generateKey">{{ __('Make a key') }}</button></div>
        @endif
    </div>
    <div class="d-flex justify-content-end gap-2 border-top pt-3 mt-4">
        <button class="btn btn-light" type="button" wire:click="$dispatch('closeModal')">{{ __('Cancel') }}</button>
        <button class="btn btn-primary" type="submit">{{ __('Save') }}</button>
    </div>
</form>
