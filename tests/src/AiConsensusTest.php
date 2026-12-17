<?php

declare(strict_types=1);

use Filament\Facades\Filament;
use Illuminate\Support\Facades\Cache;
use SolutionForest\FilamentFirewall\Ai\AiConsensus;
use SolutionForest\FilamentFirewall\Ai\AiException;
use SolutionForest\FilamentFirewall\Ai\AiManager;
use SolutionForest\FilamentFirewall\Ai\Contracts\AiDriver;
use SolutionForest\FilamentFirewall\Ai\FirewallReviewAgent;
use SolutionForest\FilamentFirewall\Data\AiVerdictResult;
use SolutionForest\FilamentFirewall\Enums\AiReviewStatus;
use SolutionForest\FilamentFirewall\Enums\AiVerdict;
use SolutionForest\FilamentFirewall\Facades\FilamentFirewall;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallAiReviewResource\Pages\ListFirewallAiReviews;
use SolutionForest\FilamentFirewall\Models\FirewallAiReview;
use SolutionForest\FilamentFirewall\Models\FirewallEvent;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Services\AiReviewService;
use SolutionForest\FilamentFirewall\Tests\Fixtures\TestUser;

use function Pest\Livewire\livewire;

beforeEach(function (): void {
    Cache::flush();
    app(AiManager::class)->forgetExtensions();
    config()->set('filament-firewall.bypass.ips', ['127.0.0.1', '::1']);
    config()->set('filament-firewall.ai.enabled', true);
    // These tests exercise the AI-bans-first flow; `approve` is the default.
    config()->set('filament-firewall.ai.auto_ban.mode', 'auto');
    config()->set('filament-firewall.ai.consensus.enabled', true);
    config()->set('filament-firewall.ai.consensus.min_agree', 2);
    config()->set('ai.default', 'openai');

    // A scripted model: answers every subject id with its configured verdict/confidence, or fails.
    app(AiManager::class)->extend('scripted', fn (array $config): AiDriver => new class($config) implements AiDriver
    {
        public function __construct(private array $config) {}

        public function complete(string $system, string $prompt, array $jsonSchema): string
        {
            if (($this->config['fail'] ?? false) === true) {
                throw new AiException('model offline');
            }

            preg_match_all('/"id": "([sa]\d+)"/', $prompt, $matches);

            return json_encode(['results' => array_map(fn (string $id): array => [
                'id' => $id,
                'verdict' => $this->config['verdict'],
                'confidence' => $this->config['confidence'],
                'summary' => $this->config['name'].' says '.$this->config['verdict'],
                'evidence' => [$this->config['name'].' evidence'],
            ], $matches[1])]);
        }

        public function label(): string
        {
            return (string) $this->config['name'];
        }
    });
});

/**
 * @param  array<string, array{0: string, 1: int}|'fail'>  $models
 */
function panelOf(array $models): void
{
    $names = [];

    foreach ($models as $name => $answer) {
        config()->set("filament-firewall.ai.connections.{$name}", $answer === 'fail'
            ? ['driver' => 'scripted', 'name' => $name, 'fail' => true]
            : ['driver' => 'scripted', 'name' => $name, 'verdict' => $answer[0], 'confidence' => $answer[1]]);
        $names[] = $name;
    }

    config()->set('filament-firewall.ai.consensus.models', $names);
}

function probeTraffic(string $ip = '203.0.113.10'): void
{
    foreach (range(1, 3) as $i) {
        FirewallEvent::query()->create([
            'ip' => $ip, 'reason' => FirewallEvent::REASON_PROBE, 'method' => 'GET',
            'path' => '/.env', 'status_code' => 404, 'created_at' => now(),
        ]);
    }
}

function vote(string $verdict, int $confidence, array $evidence = []): AiVerdictResult
{
    return new AiVerdictResult('s1', AiVerdict::from($verdict), $confidence, "{$verdict} {$confidence}", $evidence);
}

describe('combine()', function (): void {
    it('reaches quorum when enough models confidently vote malicious', function (): void {
        $result = AiConsensus::combine([
            'a' => [vote('malicious', 95, ['probe hits'])],
            'b' => [vote('malicious', 91, ['probe hits', 'curl UA'])],
            'c' => [vote('benign', 60)],
        ], ['s1'], panelSize: 3, minAgree: 2, minConfidence: 90)[0];

        expect($result->quorum)->toBeTrue()
            ->and($result->verdict)->toBe(AiVerdict::Malicious)
            ->and($result->confidence)->toBe(93)
            ->and($result->summary)->toBe('malicious 95')
            ->and($result->evidence)->toBe(['probe hits', 'curl UA'])
            ->and($result->votes)->toHaveCount(3);
    });

    it('never allows a ban from one very confident model', function (): void {
        $result = AiConsensus::combine([
            'a' => [vote('malicious', 100)],
            'b' => [vote('malicious', 85)],
            'c' => [vote('malicious', 70)],
        ], ['s1'], panelSize: 3, minAgree: 2, minConfidence: 90)[0];

        expect($result->quorum)->toBeFalse()
            ->and($result->verdict)->toBe(AiVerdict::Malicious)
            ->and($result->confidence)->toBe(85);
    });

    it('uses the majority verdict and turns ties into unsure', function (): void {
        $majority = AiConsensus::combine([
            'a' => [vote('benign', 80)], 'b' => [vote('benign', 60)], 'c' => [vote('malicious', 99)],
        ], ['s1'], 3, 2, 90)[0];
        $tie = AiConsensus::combine([
            'a' => [vote('benign', 80)], 'b' => [vote('malicious', 99)],
        ], ['s1'], 2, 2, 90)[0];

        expect($majority->verdict)->toBe(AiVerdict::Benign)
            ->and($majority->confidence)->toBe(70)
            ->and($majority->quorum)->toBeFalse()
            ->and($tie->verdict)->toBe(AiVerdict::Unsure)
            ->and($tie->quorum)->toBeFalse();
    });
});

it('auto-bans only when at least min_agree models agree', function (): void {
    panelOf(['gpt' => ['malicious', 95], 'claude' => ['malicious', 92], 'gemini' => ['benign', 70]]);
    probeTraffic();

    $report = app(AiReviewService::class)->run();
    $review = FirewallAiReview::query()->sole();

    expect($report->autoBanned)->toBe(1)
        ->and($report->calls)->toBe(3)
        ->and($review->status)->toBe(AiReviewStatus::AutoBanned)
        ->and($review->votes)->toHaveCount(3)
        ->and($review->agreementLabel())->toBe('2/3 agree')
        ->and($review->model)->toBe('consensus(2/3): gpt, claude, gemini')
        ->and(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeTrue()
        ->and(FirewallRule::query()->where('source', FirewallRule::SOURCE_AI)->sole()->reason)->toStartWith('AI consensus 2/3 (94%)');
});

it('stores the review but does not ban when only one model is sure', function (): void {
    panelOf(['gpt' => ['malicious', 99], 'claude' => ['benign', 80], 'gemini' => ['unsure', 50]]);
    probeTraffic();

    $report = app(AiReviewService::class)->run();
    $review = FirewallAiReview::query()->sole();

    expect($report->autoBanned)->toBe(0)
        ->and($review->status)->toBe(AiReviewStatus::Pending)
        ->and($review->verdict)->toBe(AiVerdict::Unsure)
        ->and(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeFalse();
});

it('does not ban when agreeing models are below the auto-ban confidence', function (): void {
    panelOf(['gpt' => ['malicious', 95], 'claude' => ['malicious', 80]]);
    probeTraffic();

    $report = app(AiReviewService::class)->run();

    expect($report->autoBanned)->toBe(0)
        ->and(FirewallAiReview::query()->sole()->verdict)->toBe(AiVerdict::Malicious)
        ->and(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeFalse();
});

it('keeps voting when one model fails and reports which one', function (): void {
    panelOf(['gpt' => ['malicious', 95], 'claude' => ['malicious', 93], 'gemini' => 'fail']);
    probeTraffic();

    $report = app(AiReviewService::class)->run();

    expect($report->autoBanned)->toBe(1)
        ->and($report->errors)->toBe(['[gemini] model offline'])
        ->and(FirewallAiReview::query()->sole()->agreementLabel())->toBe('2/2 agree');
});

it('cannot reach quorum when too few models answer', function (): void {
    panelOf(['gpt' => ['malicious', 95], 'claude' => 'fail', 'gemini' => 'fail']);
    probeTraffic();

    $report = app(AiReviewService::class)->run();

    expect($report->autoBanned)->toBe(0)
        ->and($report->reviewed)->toBe(1)
        ->and(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeFalse();
});

it('stops when every model fails', function (): void {
    panelOf(['gpt' => 'fail', 'claude' => 'fail']);
    probeTraffic();

    $report = app(AiReviewService::class)->run();

    expect($report->reviewed)->toBe(0)
        ->and($report->errors)->toBe(['[gpt] model offline', '[claude] model offline']);
});

it('counts every model call against the daily budget', function (): void {
    config()->set('filament-firewall.ai.budget.max_calls_per_day', 2);
    panelOf(['gpt' => ['malicious', 95], 'claude' => ['malicious', 95], 'gemini' => ['malicious', 95]]);
    probeTraffic();

    $report = app(AiReviewService::class)->run();

    expect($report->calls)->toBe(2)
        ->and($report->budgetExhausted)->toBeTrue()
        ->and(FirewallAiReview::query()->sole()->votes)->toHaveCount(2);
});

it('accepts inline laravel/ai provider entries as panel members', function (): void {
    config()->set('filament-firewall.ai.consensus.models', [['provider' => 'openai'], ['provider' => 'anthropic', 'model' => 'claude-test']]);
    FirewallReviewAgent::fake(fn (): array => ['results' => [
        ['id' => 's1', 'verdict' => 'malicious', 'confidence' => 96, 'summary' => 'Env probing', 'evidence' => []],
    ]]);
    probeTraffic();

    $report = app(AiReviewService::class)->run();

    expect($report->autoBanned)->toBe(1)
        ->and(FirewallAiReview::query()->sole()->model)->toBe('consensus(2/2): laravel_ai:openai, laravel_ai:anthropic:claude-test');
    FirewallReviewAgent::assertPromptedTimes(2);
});

it('uses the single connection when consensus is disabled', function (): void {
    config()->set('filament-firewall.ai.consensus.enabled', false);
    panelOf(['gpt' => ['malicious', 95], 'claude' => ['malicious', 95]]);

    expect(app(AiManager::class)->panel()->isConsensus())->toBeFalse();
});

it('scores appeals with the panel and stores each vote', function (): void {
    panelOf(['gpt' => ['benign', 80], 'claude' => ['benign', 70]]);
    FilamentFirewall::ban('203.0.113.50', 60, 'test', FirewallRule::SOURCE_AUTO_BAN);
    $appeal = app(AiReviewService::class)->submitAppeal('203.0.113.50', null, 'I was reading the docs and got blocked.');

    app(AiReviewService::class)->reviewPendingAppeals();

    expect($appeal->refresh()->verdict)->toBe(AiVerdict::Benign)
        ->and($appeal->confidence)->toBe(75)
        ->and($appeal->votes)->toHaveCount(2)
        ->and(FilamentFirewall::withinBlocklist('203.0.113.50'))->toBeTrue();
});

it('shows the agreement next to the verdict on the AI Review page', function (): void {
    $this->actingAs(TestUser::query()->create(['name' => 'Admin', 'email' => 'c@example.test', 'password' => bcrypt('x')]));
    Filament::setCurrentPanel(Filament::getPanel('admin'));
    panelOf(['gpt' => ['malicious', 95], 'claude' => ['malicious', 93], 'gemini' => ['benign', 60]]);
    config()->set('filament-firewall.ai.auto_ban.enabled', false);
    probeTraffic();

    app(AiReviewService::class)->run();

    livewire(ListFirewallAiReviews::class)->assertSee('Malicious 94% · 2/3 agree');
});
