<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\Route;
use SolutionForest\FilamentFirewall\Ai\FirewallReviewAgent;
use SolutionForest\FilamentFirewall\Enums\AiReviewStatus;
use SolutionForest\FilamentFirewall\Facades\FilamentFirewall;
use SolutionForest\FilamentFirewall\Jobs\RunAiReview;
use SolutionForest\FilamentFirewall\Middleware\ProtectWithFirewall;
use SolutionForest\FilamentFirewall\Models\FirewallAiReview;
use SolutionForest\FilamentFirewall\Models\FirewallEvent;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Services\AiReviewService;

beforeEach(function (): void {
    Cache::flush();
    Queue::fake();
    config()->set('filament-firewall.bypass.ips', []);
    config()->set('filament-firewall.rate_limit.enabled', false);
    config()->set('filament-firewall.ai.enabled', true);
    config()->set('ai.default', 'openai');
    config()->set('queue.default', 'database');

    Route::middleware(ProtectWithFirewall::class)->get('/{any}', fn () => 'ok')->where('any', '.*');
});

afterEach(fn () => FilamentFirewall::resolveScopeUsing(null));

it('answers the blocked request at once and queues an AI review for the next requests', function (): void {
    $this->get('/.env', ['REMOTE_ADDR' => '203.0.113.10'])->assertNotFound();

    Queue::assertPushed(RunAiReview::class, static fn (RunAiReview $job): bool => $job->scope === null
        && $job->connection === 'database'
        && $job->delay !== null);
});

it('queues at most one review per scope per debounce window', function (): void {
    FilamentFirewall::resolveScopeUsing(static fn ($request): string => 'host:'.$request->getHost());

    foreach (range(1, 5) as $_) {
        $this->get('http://a.example.test/.env', ['REMOTE_ADDR' => '203.0.113.10']);
    }

    $this->get('http://b.example.test/.env', ['REMOTE_ADDR' => '203.0.113.10']);

    Queue::assertPushed(RunAiReview::class, 2);
    Queue::assertPushed(RunAiReview::class, static fn (RunAiReview $job): bool => $job->scope === 'host:a.example.test');
    Queue::assertPushed(RunAiReview::class, static fn (RunAiReview $job): bool => $job->scope === 'host:b.example.test');
});

it('uses the configured queue connection and queue name', function (): void {
    config()->set('filament-firewall.ai.review.queue.connection', 'redis');
    config()->set('filament-firewall.ai.review.queue.queue', 'firewall');

    $this->get('/.env', ['REMOTE_ADDR' => '203.0.113.10']);

    Queue::assertPushed(RunAiReview::class, static fn (RunAiReview $job): bool => $job->connection === 'redis' && $job->queue === 'firewall');
});

it('does not queue anything when it would run on the request path or is switched off', function (string $setting, mixed $value): void {
    config()->set($setting, $value);

    $this->get('/.env', ['REMOTE_ADDR' => '203.0.113.10'])->assertNotFound();

    Queue::assertNothingPushed();
})->with([
    'sync queue connection' => ['queue.default', 'sync'],
    'queue trigger off' => ['filament-firewall.ai.review.queue.enabled', false],
    'AI off' => ['filament-firewall.ai.enabled', false],
]);

it('runs the normal review pipeline for its scope when the job is handled', function (): void {
    foreach (range(1, 3) as $_) {
        FirewallEvent::query()->create(['scope' => 'host:a.example.test', 'ip' => '203.0.113.10', 'reason' => FirewallEvent::REASON_PROBE, 'method' => 'GET', 'path' => '/.env', 'status_code' => 404, 'created_at' => now()]);
        FirewallEvent::query()->create(['scope' => 'host:b.example.test', 'ip' => '203.0.113.11', 'reason' => FirewallEvent::REASON_PROBE, 'method' => 'GET', 'path' => '/.env', 'status_code' => 404, 'created_at' => now()]);
    }

    FirewallReviewAgent::fake(fn (): array => ['results' => [
        ['id' => 's1', 'verdict' => 'malicious', 'confidence' => 95, 'summary' => 'Env probing', 'evidence' => []],
    ]]);

    app()->call([new RunAiReview('host:a.example.test'), 'handle']);

    $review = FirewallAiReview::query()->sole();

    expect($review->scope)->toBe('host:a.example.test')
        ->and($review->ip)->toBe('203.0.113.10');
});

it('lets a human decide by default: the AI recommends and blocks nothing', function (): void {
    config()->offsetUnset('filament-firewall.ai.auto_ban.mode');

    foreach (range(1, 3) as $_) {
        FirewallEvent::query()->create(['ip' => '203.0.113.10', 'reason' => FirewallEvent::REASON_PROBE, 'method' => 'GET', 'path' => '/.env', 'status_code' => 404, 'created_at' => now()]);
    }

    FirewallReviewAgent::fake(fn (): array => ['results' => [
        ['id' => 's1', 'verdict' => 'malicious', 'confidence' => 99, 'summary' => 'Env probing', 'evidence' => []],
    ]]);

    app(AiReviewService::class)->run();

    expect(AiReviewService::banMode())->toBe('approve')
        ->and(FirewallAiReview::query()->sole()->status)->toBe(AiReviewStatus::AwaitingApproval)
        ->and(FirewallRule::query()->count())->toBe(0)
        ->and(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeFalse();
});

it('ships approve as the default ban mode', function (): void {
    $config = require __DIR__.'/../../config/filament-firewall.php';

    expect($config['ai']['auto_ban']['mode'])->toBe('approve');
});
