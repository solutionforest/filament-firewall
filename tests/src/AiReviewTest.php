<?php

declare(strict_types=1);

use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use SolutionForest\FilamentFirewall\Ai\AiManager;
use SolutionForest\FilamentFirewall\Ai\Contracts\AiDriver;
use SolutionForest\FilamentFirewall\Enums\AiReviewStatus;
use SolutionForest\FilamentFirewall\Enums\AiVerdict;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Facades\FilamentFirewall;
use SolutionForest\FilamentFirewall\Models\FirewallAiReview;
use SolutionForest\FilamentFirewall\Models\FirewallEvent;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Services\AiReviewService;

const AI_ENDPOINT = 'https://ai.test/v1/chat/completions';

beforeEach(function (): void {
    Cache::flush();
    app(AiManager::class)->forgetExtensions();

    config()->set('filament-firewall.bypass.ips', ['127.0.0.1', '::1']);
    config()->set('filament-firewall.trusted_proxies', []);
    config()->set('filament-firewall.ai.enabled', true);
    config()->set('filament-firewall.ai.connection', 'openai');
    config()->set('filament-firewall.ai.connections.openai.base_url', 'https://ai.test/v1');
    config()->set('filament-firewall.ai.connections.openai.api_key', 'sk-test');
    config()->set('filament-firewall.ai.connections.openai.model', 'test-model');
});

function blockedRequests(string $ip, int $count, string $reason = FirewallEvent::REASON_PROBE, ?string $scope = null, string $path = '/.env'): void
{
    for ($i = 0; $i < $count; $i++) {
        FirewallEvent::query()->create([
            'scope' => $scope,
            'ip' => $ip,
            'reason' => $reason,
            'method' => 'GET',
            'path' => $path.'?token=secret'.$i,
            'user_agent' => 'curl/8.0',
            'status_code' => 404,
            'created_at' => now()->subMinutes(5),
        ]);
    }
}

/**
 * @param  list<array<string, mixed>>  $results
 */
function aiAnswers(array $results): void
{
    Http::fake([AI_ENDPOINT => Http::response([
        'choices' => [['message' => ['content' => json_encode(['results' => $results])]]],
    ])]);
}

/**
 * Fake endpoint that echoes one verdict per subject id it receives.
 */
function aiAnswersEvery(string $verdict, int $confidence): void
{
    Http::fake([AI_ENDPOINT => function (HttpRequest $request) use ($verdict, $confidence) {
        preg_match_all('/"id": "(s\d+)"/', (string) $request['messages'][1]['content'], $matches);

        return Http::response(['choices' => [['message' => ['content' => json_encode(['results' => array_map(
            static fn (string $id): array => ['id' => $id, 'verdict' => $verdict, 'confidence' => $confidence, 'summary' => "Verdict for {$id}", 'evidence' => []],
            $matches[1],
        )])]]]]);
    }]);
}

it('groups blocked events per subject and requires min_events', function (): void {
    blockedRequests('203.0.113.10', 5);
    blockedRequests('203.0.113.11', 2);
    blockedRequests('2001:db8:1:2::1', 2);
    blockedRequests('2001:db8:1:2::2', 2);

    $candidates = app(AiReviewService::class)->candidates();

    expect(array_map(fn ($c): string => $c->subject, $candidates))
        ->toEqualCanonicalizing(['203.0.113.10', '2001:db8:1:2::/64'])
        ->and($candidates[0]->subject)->toBe('203.0.113.10')
        ->and($candidates[0]->eventCount)->toBe(5);

    $ipv6 = collect($candidates)->firstWhere('subject', '2001:db8:1:2::/64');
    expect($ipv6->payload['distinct_ips'])->toBe(2);
});

it('ignores events outside the lookback window', function (): void {
    blockedRequests('203.0.113.10', 5);
    FirewallEvent::query()->update(['created_at' => now()->subHours(3)]);

    expect(app(AiReviewService::class)->candidates())->toBe([]);
});

it('never sends bypassed, trusted-proxy or allowlisted IPs for review', function (): void {
    config()->set('filament-firewall.bypass.ips', ['198.51.100.1']);
    config()->set('filament-firewall.trusted_proxies', ['198.51.100.2']);
    FirewallRule::query()->create(['ip' => '198.51.100.3', 'action' => RuleAction::Allow]);

    blockedRequests('198.51.100.1', 5);
    blockedRequests('198.51.100.2', 5);
    blockedRequests('198.51.100.3', 5);
    blockedRequests('198.51.100.4', 5);

    expect(array_map(fn ($c): string => $c->subject, app(AiReviewService::class)->candidates()))->toBe(['198.51.100.4']);
});

it('sends a keyed hash instead of the IP by default and strips query strings', function (): void {
    blockedRequests('203.0.113.10', 3);
    aiAnswersEvery('unsure', 40);

    app(AiReviewService::class)->run();

    Http::assertSent(function (HttpRequest $request): bool {
        $body = $request->body();

        return ! str_contains($body, '203.0.113.10')
            && ! str_contains($body, 'token=secret')
            && str_contains($body, '\"subject\": \"ip_')
            && str_contains($body, '/.env');
    });

    expect(FirewallAiReview::query()->sole()->ip)->toBe('203.0.113.10');
});

it('sends the raw IP when hashing is disabled', function (): void {
    config()->set('filament-firewall.ai.privacy.hash_ip', false);
    config()->set('filament-firewall.ai.privacy.send_user_agent', false);
    blockedRequests('203.0.113.10', 3);
    aiAnswersEvery('unsure', 40);

    app(AiReviewService::class)->run();

    Http::assertSent(fn (HttpRequest $request): bool => str_contains($request->body(), '203.0.113.10')
        && ! str_contains($request->body(), 'curl/8.0'));
});

it('calls the OpenAI-compatible endpoint with the key, model and structured output schema', function (): void {
    blockedRequests('203.0.113.10', 3);
    aiAnswersEvery('unsure', 40);

    app(AiReviewService::class)->run();

    Http::assertSent(fn (HttpRequest $request): bool => $request->url() === AI_ENDPOINT
        && $request->hasHeader('Authorization', 'Bearer sk-test')
        && $request['model'] === 'test-model'
        && $request['response_format']['type'] === 'json_schema'
        && $request['response_format']['json_schema']['strict'] === true);
});

it('uses json_object or no response_format for gateways without structured outputs', function (string $format, ?string $expected): void {
    config()->set('filament-firewall.ai.connections.openai.response_format', $format);
    config()->set('filament-firewall.ai.connections.openai.api_key', null);
    blockedRequests('203.0.113.10', 3);
    aiAnswersEvery('unsure', 40);

    app(AiReviewService::class)->run();

    Http::assertSent(fn (HttpRequest $request): bool => ($request['response_format']['type'] ?? null) === $expected
        && ! $request->hasHeader('Authorization'));
})->with([
    ['json_object', 'json_object'],
    ['none', null],
]);

it('stores reviews and auto-bans only confident malicious verdicts', function (): void {
    blockedRequests('203.0.113.10', 6);
    blockedRequests('203.0.113.11', 5);
    blockedRequests('203.0.113.12', 4);
    blockedRequests('203.0.113.13', 3);

    aiAnswers([
        ['id' => 's1', 'verdict' => 'malicious', 'confidence' => 95, 'summary' => 'Scanner probing .env', 'evidence' => ['6 probe hits']],
        ['id' => 's2', 'verdict' => 'malicious', 'confidence' => 70, 'summary' => 'Probably a scanner', 'evidence' => []],
        ['id' => 's3', 'verdict' => 'benign', 'confidence' => 99, 'summary' => 'Looks like a person', 'evidence' => []],
        ['id' => 's4', 'verdict' => 'unsure', 'confidence' => 50, 'summary' => 'Not enough data', 'evidence' => []],
    ]);

    $report = app(AiReviewService::class)->run();

    expect($report->reviewed)->toBe(4)
        ->and($report->autoBanned)->toBe(1)
        ->and($report->calls)->toBe(1);

    $banned = FirewallAiReview::query()->where('ip', '203.0.113.10')->sole();
    expect($banned->status)->toBe(AiReviewStatus::AutoBanned)
        ->and($banned->verdict)->toBe(AiVerdict::Malicious)
        ->and($banned->confidence)->toBe(95)
        ->and($banned->evidence)->toBe(['6 probe hits'])
        ->and($banned->event_count)->toBe(6)
        ->and($banned->model)->toBe('openai_compatible:test-model');

    expect(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeTrue()
        ->and(FilamentFirewall::withinBlocklist('203.0.113.11'))->toBeFalse()
        ->and(FirewallRule::query()->where('source', FirewallRule::SOURCE_AI)->sole()->expires_at)->not->toBeNull()
        ->and(FirewallAiReview::query()->pending()->count())->toBe(3);
});

it('lets admins lift an AI ban through the normal unban path', function (): void {
    blockedRequests('203.0.113.10', 3);
    aiAnswersEvery('malicious', 99);

    app(AiReviewService::class)->run();
    expect(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeTrue();

    FilamentFirewall::unban('203.0.113.10');

    expect(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeFalse()
        ->and(FirewallRule::query()->withTrashed()->count())->toBe(0);
});

it('does not auto-ban when AI auto-ban is disabled', function (): void {
    config()->set('filament-firewall.ai.auto_ban.enabled', false);
    blockedRequests('203.0.113.10', 3);
    aiAnswersEvery('malicious', 100);

    $report = app(AiReviewService::class)->run();

    expect($report->autoBanned)->toBe(0)
        ->and(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeFalse()
        ->and(FirewallAiReview::query()->sole()->status)->toBe(AiReviewStatus::Pending);
});

it('caps AI auto-bans per day', function (): void {
    config()->set('filament-firewall.ai.auto_ban.max_per_day', 1);
    blockedRequests('203.0.113.10', 4);
    blockedRequests('203.0.113.11', 3);
    aiAnswersEvery('malicious', 100);

    expect(app(AiReviewService::class)->run()->autoBanned)->toBe(1);
});

it('does not resend a subject reviewed within reuse_verdict_hours', function (): void {
    blockedRequests('203.0.113.10', 3);
    aiAnswersEvery('unsure', 40);

    app(AiReviewService::class)->run();
    $second = app(AiReviewService::class)->run();

    expect($second->candidates)->toBe(0)
        ->and(FirewallAiReview::query()->count())->toBe(1);
    Http::assertSentCount(1);
});

it('batches subjects and stops at the daily call budget', function (): void {
    config()->set('filament-firewall.ai.review.batch_size', 1);
    config()->set('filament-firewall.ai.budget.max_calls_per_day', 2);
    blockedRequests('203.0.113.10', 5);
    blockedRequests('203.0.113.11', 4);
    blockedRequests('203.0.113.12', 3);
    aiAnswersEvery('unsure', 40);

    $report = app(AiReviewService::class)->run();

    expect($report->calls)->toBe(2)
        ->and($report->reviewed)->toBe(2)
        ->and($report->budgetExhausted)->toBeTrue();
    Http::assertSentCount(2);
});

it('fails open on endpoint errors without storing anything or touching traffic', function (): void {
    blockedRequests('203.0.113.10', 3);
    Http::fake([AI_ENDPOINT => Http::response(['error' => ['message' => 'invalid api key']], 401)]);

    $report = app(AiReviewService::class)->run();

    expect($report->reviewed)->toBe(0)
        ->and($report->errors)->toBe(['AI endpoint returned HTTP 401: invalid api key'])
        ->and(FirewallAiReview::query()->count())->toBe(0)
        ->and(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeFalse();
});

it('drops unknown ids, invalid verdicts and malformed entries and clamps confidence', function (): void {
    blockedRequests('203.0.113.10', 4);
    blockedRequests('203.0.113.11', 3);

    Http::fake([AI_ENDPOINT => Http::response(['choices' => [['message' => ['content' => "Sure!\n```json\n".json_encode(['results' => [
        ['id' => 's1', 'verdict' => 'Benign', 'confidence' => 250, 'summary' => "Looks\nfine", 'evidence' => ['a', 'b', 'c', 'd', 'e', 'f', 7]],
        ['id' => 's1', 'verdict' => 'malicious', 'confidence' => 100, 'summary' => 'duplicate', 'evidence' => []],
        ['id' => 's2', 'verdict' => 'definitely-bad', 'confidence' => 100, 'summary' => 'x', 'evidence' => []],
        ['id' => 's99', 'verdict' => 'malicious', 'confidence' => 100, 'summary' => 'not in batch', 'evidence' => []],
    ]])."\n```"]]]])]);

    $report = app(AiReviewService::class)->run();
    $review = FirewallAiReview::query()->sole();

    expect($report->reviewed)->toBe(1)
        ->and($review->verdict)->toBe(AiVerdict::Benign)
        ->and($review->confidence)->toBe(100)
        ->and($review->summary)->toBe('Looks fine')
        ->and($review->evidence)->toBe(['a', 'b', 'c', 'd', 'e']);
});

it('reports a non-JSON answer as an error', function (): void {
    blockedRequests('203.0.113.10', 3);
    Http::fake([AI_ENDPOINT => Http::response(['choices' => [['message' => ['content' => 'I cannot help with that.']]]])]);

    expect(app(AiReviewService::class)->run()->errors)->toBe(['AI answer is not valid JSON.']);
});

it('reviews each scope separately and can filter by scope', function (): void {
    blockedRequests('203.0.113.10', 3, scope: 'site:1');
    blockedRequests('203.0.113.10', 3, scope: 'site:2');

    expect(app(AiReviewService::class)->candidates())->toHaveCount(2)
        ->and(app(AiReviewService::class)->candidates('site:2', filterScope: true))->toHaveCount(1);

    aiAnswersEvery('malicious', 99);
    app(AiReviewService::class)->run('site:2', filterScope: true);

    expect(FilamentFirewall::withinBlocklist('203.0.113.10', 'site:2'))->toBeTrue()
        ->and(FilamentFirewall::withinBlocklist('203.0.113.10', 'site:1'))->toBeFalse();
});

it('supports custom drivers registered with extend()', function (): void {
    config()->set('filament-firewall.ai.connections.custom', ['driver' => 'fake', 'answer' => 'unsure']);
    config()->set('filament-firewall.ai.connection', 'custom');

    app(AiManager::class)->extend('fake', fn (array $config): AiDriver => new class((string) $config['answer']) implements AiDriver
    {
        public function __construct(private string $answer) {}

        public function complete(string $system, string $prompt, array $jsonSchema): string
        {
            return json_encode(['results' => [['id' => 's1', 'verdict' => $this->answer, 'confidence' => 10, 'summary' => 'custom', 'evidence' => []]]]);
        }

        public function label(): string
        {
            return 'fake';
        }
    });

    blockedRequests('203.0.113.10', 3);
    app(AiReviewService::class)->run();

    expect(FirewallAiReview::query()->sole()->model)->toBe('fake');
    Http::assertNothingSent();
});

it('reports an unknown connection as an error', function (): void {
    config()->set('filament-firewall.ai.connection', 'missing');
    blockedRequests('203.0.113.10', 3);

    expect(app(AiReviewService::class)->run()->errors)
        ->toBe(['AI connection [missing] is not defined in filament-firewall.ai.connections.']);
});

it('skips the review command while AI is disabled', function (): void {
    config()->set('filament-firewall.ai.enabled', false);
    blockedRequests('203.0.113.10', 3);
    Http::fake();

    $this->artisan('filament-firewall:ai-review')->assertSuccessful();

    Http::assertNothingSent();
});

it('runs the review command', function (): void {
    blockedRequests('203.0.113.10', 3);
    aiAnswersEvery('unsure', 40);

    $this->artisan('filament-firewall:ai-review')
        ->expectsOutputToContain('1 candidate(s), 1 reviewed, 0 auto-banned, 1 model call(s)')
        ->assertSuccessful();
});

it('fails the review command on AI errors', function (): void {
    blockedRequests('203.0.113.10', 3);
    Http::fake([AI_ENDPOINT => Http::response([], 500)]);

    $this->artisan('filament-firewall:ai-review')->assertFailed();
});

it('checks the connection with ai-test without sending traffic data', function (): void {
    aiAnswers([['id' => 't1', 'verdict' => 'benign', 'confidence' => 100, 'summary' => 'Connection works.', 'evidence' => []]]);

    $this->artisan('filament-firewall:ai-test')
        ->expectsOutputToContain('works (openai_compatible:test-model)')
        ->assertSuccessful();

    Http::assertSent(fn (HttpRequest $request): bool => ! str_contains($request->body(), 'DATA'));
});

it('fails ai-test when the connection rejects the request', function (): void {
    Http::fake([AI_ENDPOINT => Http::response(['error' => ['message' => 'bad key']], 401)]);

    $this->artisan('filament-firewall:ai-test')
        ->expectsOutputToContain('HTTP 401: bad key')
        ->assertFailed();
});

it('schedules the AI review only when AI is enabled', function (bool $enabled): void {
    config()->set('filament-firewall.ai.enabled', $enabled);
    $this->app->forgetInstance(Schedule::class);

    $events = collect(app(Schedule::class)->events())
        ->filter(fn ($event): bool => str_contains((string) $event->command, 'filament-firewall:ai-review'));

    expect($events)->toHaveCount($enabled ? 1 : 0);
})->with([true, false]);

it('prunes old AI reviews during cleanup', function (): void {
    FirewallAiReview::query()->create([
        'subject' => '203.0.113.10', 'ip' => '203.0.113.10', 'verdict' => AiVerdict::Benign,
        'confidence' => 90, 'summary' => 'old',
    ])->forceFill(['created_at' => now()->subDays(120)])->save();
    FirewallAiReview::query()->create([
        'subject' => '203.0.113.11', 'ip' => '203.0.113.11', 'verdict' => AiVerdict::Benign,
        'confidence' => 90, 'summary' => 'new',
    ]);

    $this->artisan('filament-firewall:cleanup')->assertSuccessful();

    expect(FirewallAiReview::query()->pluck('summary')->all())->toBe(['new']);
});
