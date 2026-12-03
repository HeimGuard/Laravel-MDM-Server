<?php

namespace App\Http\Controllers\System;

use App\Http\Controllers\BaseController;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Queue;
use SteelAnts\LaravelBoilerplate\Helpers\JobHelper;
use SteelAnts\LaravelBoilerplate\Models\FailedJob;
use SteelAnts\LaravelBoilerplate\Models\Job;

class JobsController extends BaseController
{
    /** Queues the app dispatches to (default and the security feed). */
    private const QUEUES = ['default', 'security'];

    /** Waiting jobs of any queue driver (the `jobs` table only exists for `database`). */
    private function waitingCount(): int
    {
        if (config('queue.default') === 'database') {
            return Job::count();
        }

        try {
            return (int) collect(self::QUEUES)->sum(fn ($queue) => Queue::size($queue));
        } catch (\Throwable) {
            return 0; // sync driver has no queue
        }
    }

    public function index()
    {
        $jobClasses = JobHelper::getAllManuallyRunnableJobs();

        return view('system.job.index', [
            'layout' => config('boilerplate.layouts.system'),
            'waiting_count' => $this->waitingCount(),
            'waiting_listable' => config('queue.default') === 'database',
            'failed_count' => FailedJob::count(),
            'jobs_classes' => $jobClasses,
        ]);
    }

    public function clear()
    {
        DB::table('failed_jobs')->delete();

        return redirect()->route('system.jobs.index')->with('success', __('Jobs cleared!'));
    }

    public function rerun()
    {
        Artisan::call('queue:retry', ['id' => ['all']]);

        return redirect()->route('system.jobs.index')->with('success', __('Failed jobs queued for retry!'));
    }

    public function stop()
    {
        if (config('queue.default') === 'database') {
            DB::table('jobs')->delete();
        } else {
            $connection = Queue::connection();
            foreach (self::QUEUES as $queue) {
                if (method_exists($connection, 'clear')) {
                    $connection->clear($queue);
                }
            }
        }

        return redirect()->route('system.jobs.index')->with('success', __('Waiting jobs stopped!'));
    }
}
