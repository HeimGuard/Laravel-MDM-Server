<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\SecurityFinding;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * The one thing the API of the portal (`/api/v1`) writes: acknowledging the open findings, as the button of the Security page does
 * (the same `SecurityFinding::acknowledge()`, with the user of the token, and the same entry in the history of the device). Nothing
 * else is changed, and nothing is returned but the number of findings. Contract: docs/api.md.
 */
class FindingController extends Controller
{
    private const MAX = 500;

    /**
     * Acknowledge the open findings (not resolved, acknowledged or stale) that match `ids` (concrete findings) and/or `device_id` (one
     * host), narrowed by `rule_id` and `severity`. One of `ids` and `device_id` is required: a rule or a severity alone never
     * touches the findings of every device. `dry_run` only counts them.
     */
    public function acknowledge(Request $request): JsonResponse
    {
        $data = $request->validate([
            'ids' => ['sometimes', 'array', 'max:'.self::MAX],
            'ids.*' => ['integer'],
            'device_id' => ['sometimes', 'integer'],
            'rule_id' => ['sometimes', 'integer'],
            'severity' => ['sometimes', 'string', 'in:critical,high,medium,low,info'],
            'dry_run' => ['sometimes', 'boolean'],
        ]);
        if (empty($data['ids']) && ! isset($data['device_id'])) {
            return response()->json(['error' => 'ids or device_id is required'], 422);
        }

        $query = SecurityFinding::query()->with(['rule', 'device'])->filtered('open', $data['severity'] ?? '')
            ->when(! empty($data['ids']), fn ($q) => $q->whereIn('id', $data['ids']))
            ->when(isset($data['device_id']), fn ($q) => $q->where('device_id', $data['device_id']))
            ->when(isset($data['rule_id']), fn ($q) => $q->where('security_rule_id', $data['rule_id']))
            ->orderBy('id');
        $findings = $query->limit(self::MAX + 1)->get();
        if ($findings->count() > self::MAX) {
            return response()->json(['error' => 'more than '.self::MAX.' findings match, narrow the filter'], 422);
        }
        if (! ($data['dry_run'] ?? false)) {
            $findings->each(fn (SecurityFinding $finding) => $finding->acknowledge($request->user()));
        }

        return response()->json(['data' => ['acknowledged' => $findings->count(), 'dry_run' => (bool) ($data['dry_run'] ?? false)]]);
    }
}
