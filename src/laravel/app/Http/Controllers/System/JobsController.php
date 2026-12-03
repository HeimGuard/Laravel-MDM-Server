<?php

namespace App\Http\Controllers\System;

use App\Http\Controllers\BaseController;
use App\Services\QueueJobsService;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use SteelAnts\LaravelBoilerplate\Helpers\JobHelper;
use SteelAnts\LaravelBoilerplate\Models\FailedJob;
use SteelAnts\LaravelBoilerplate\Models\Job;

class JobsController extends BaseController
{
    public function index()
    {
        $jobClasses = JobHelper::getAllManuallyRunnableJobs();

        return view('system.job.index', [
            'layout' => config('boilerplate.layouts.system'),
            'waiting_count' => QueueJobsService::isDatabase() ? Job::count() : QueueJobsService::waiting(),
            'queue_driver' => QueueJobsService::driver(),
            'queue_jobs' => QueueJobsService::driver() === 'redis' ? rescue(fn () => QueueJobsService::redisJobs(), [], false) : [],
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
        QueueJobsService::isDatabase() ? DB::table('jobs')->delete() : QueueJobsService::clear();

        return redirect()->route('system.jobs.index')->with('success', __('Waiting jobs stopped!'));
    }
}
