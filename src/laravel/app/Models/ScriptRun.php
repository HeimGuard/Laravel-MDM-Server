<?php

namespace App\Models;

use App\Support\Signing;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class ScriptRun extends Model
{
    /**
     * pending: waits for the agent, sent: the agent took it, then the result; noncompliant: a run
     * that only detected (manual remediation) found something to remediate.
     */
    public const STATUSES = ['pending', 'sent', 'compliant', 'noncompliant', 'remediated', 'failed', 'error', 'rejected', 'expired', 'superseded'];

    /** What the agent may report. */
    public const RESULTS = ['compliant', 'remediated', 'failed', 'error', 'rejected'];

    public const MAX_OUTPUT = 16384;

    protected $fillable = ['device_id', 'version', 'mode', 'fingerprint', 'status', 'issued_by', 'issued_at', 'expires_at'];

    protected $casts = [
        'attempt' => 'integer',
        'issued_at' => 'datetime',
        'expires_at' => 'datetime',
        'sent_at' => 'datetime',
        'finished_at' => 'datetime',
    ];

    public function script(): BelongsTo
    {
        return $this->belongsTo(Script::class);
    }

    public function device(): BelongsTo
    {
        return $this->belongsTo(Device::class);
    }

    /** Only the detection runs (manual remediation): the device gets no remediation script. */
    public function getDetectsOnlyAttribute(): bool
    {
        return $this->mode === 'detect';
    }

    /**
     * Remediate of a run that only detected: this run is sent again, now with the remediation (detection, remediation,
     * detection again), as the next attempt. It shows pending, sent and the result in the same row.
     */
    public function continueAsRemediation(Script $script, ?User $user): void
    {
        $this->forceFill([
            'attempt' => $this->attempt + 1,
            'mode' => null,
            'version' => $script->version,
            'fingerprint' => $script->fingerprint,
            'status' => 'pending',
            'issued_by' => $user?->id,
            'issued_at' => now(),
            'expires_at' => now()->addSeconds(Script::RUN_TTL),
            'sent_at' => null,
            'finished_at' => null,
            'detection_exit' => null,
            'remediation_exit' => null,
            'post_detection_exit' => null,
            'output' => null,
            'error' => null,
        ])->save();
    }

    /** The fingerprint this run must have to still be sent: the script's as it is now. */
    public function currentFingerprint(): string
    {
        return $this->detectsOnly ? $this->script->detectionFingerprint() : $this->script->fingerprint;
    }

    public static function statusLabel(string $status): string
    {
        return $status === 'noncompliant' ? __('Needs remediation') : __(ucfirst($status));
    }

    public function getFinishedAttribute(): bool
    {
        return ! in_array($this->status, ['pending', 'sent'], true);
    }

    /**
     * What the agent gets: the manifest (exactly the signed JSON), its signature and both scripts
     * in base64 (their bytes are covered by the hashes in the manifest).
     */
    public function toSignedPayload(): array
    {
        $script = $this->script;
        // A run that only detects carries no remediation (its fingerprint is without it): no agent
        // can remediate with it, also one that does not know detect_only.
        $remediation = $this->detectsOnly ? null : $script->remediation;
        $manifest = json_encode([
            'run_id' => $this->id,
            // The same run sent again (Remediate after a detection): the agent runs each attempt once (agents 1.44.0+).
            'attempt' => $this->attempt,
            'device_id' => $this->device_id,
            'script_id' => $script->id,
            'name' => $script->name,
            'version' => $this->version,
            'fingerprint' => $this->fingerprint,
            'platform' => $script->platform,
            'timeout' => $script->timeout,
            'detection_sha256' => hash('sha256', $script->detection),
            'remediation_sha256' => $remediation === null ? null : hash('sha256', $remediation),
            'detect_only' => $this->detectsOnly,
            'issued_at' => $this->issued_at->getTimestamp(),
            'expires_at' => $this->expires_at->getTimestamp(),
        ]);

        return [
            'manifest' => $manifest,
            'signature' => Signing::sign('MDM1-SCRIPT', $manifest),
            'detection' => base64_encode($script->detection),
            'remediation' => $remediation === null ? null : base64_encode($remediation),
        ];
    }

    public function getStatusColorAttribute(): string
    {
        return self::colorFor($this->status);
    }

    public static function colorFor(string $status): string
    {
        return match ($status) {
            'compliant', 'remediated' => 'success',
            'noncompliant' => 'warning',
            'failed', 'error', 'rejected' => 'danger',
            'pending', 'sent' => 'info',
            default => 'secondary',
        };
    }
}
