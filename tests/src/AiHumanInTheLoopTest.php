<?php

declare(strict_types=1);

use Filament\Facades\Filament;
use Illuminate\Support\Facades\Cache;
use SolutionForest\FilamentFirewall\Ai\FirewallReviewAgent;
use SolutionForest\FilamentFirewall\Enums\AiReviewStatus;
use SolutionForest\FilamentFirewall\Enums\AiVerdict;
use SolutionForest\FilamentFirewall\Facades\FilamentFirewall;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallAiReviewResource;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallAiReviewResource\Pages\ListFirewallAiReviews;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;
use SolutionForest\FilamentFirewall\Models\FirewallAiReview;
use SolutionForest\FilamentFirewall\Models\FirewallEvent;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Services\AiReviewService;
use SolutionForest\FilamentFirewall\Tests\Fixtures\TestUser;

use function Pest\Livewire\livewire;

beforeEach(function (): void {
    Cache::flush();
    config()->set('filament-firewall.bypass.ips', ['127.0.0.1', '::1']);
    config()->set('filament-firewall.ai.enabled', true);
    // These tests exercise the AI-bans-first flow; `approve` is the default.
    config()->set('filament-firewall.ai.auto_ban.mode', 'auto');
    config()->set('ai.default', 'openai');

    $this->actingAs(TestUser::query()->create(['name' => 'Admin', 'email' => 'hitl@example.test', 'password' => bcrypt('x')]));
    Filament::setCurrentPanel(Filament::getPanel('admin'));
    FilamentFirewallPlugin::get()->authorizeManageUsing(static fn (): bool => true);
});

function maliciousTraffic(string $ip = '203.0.113.10', int $confidence = 95): void
{
    foreach (range(1, 3) as $i) {
        FirewallEvent::query()->create([
            'ip' => $ip, 'reason' => FirewallEvent::REASON_PROBE, 'method' => 'GET',
            'path' => '/.env', 'status_code' => 404, 'created_at' => now(),
        ]);
    }

    FirewallReviewAgent::fake(fn (): array => ['results' => [
        ['id' => 's1', 'verdict' => 'malicious', 'confidence' => $confidence, 'summary' => 'Env probing', 'evidence' => []],
    ]]);
}

it('only recommends the ban in approve mode and blocks nothing', function (): void {
    config()->set('filament-firewall.ai.auto_ban.mode', 'approve');
    maliciousTraffic();

    $report = app(AiReviewService::class)->run();
    $review = FirewallAiReview::query()->sole();

    expect($report->autoBanned)->toBe(0)
        ->and($report->awaitingApproval)->toBe(1)
        ->and($review->status)->toBe(AiReviewStatus::AwaitingApproval)
        ->and(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeFalse()
        ->and(FirewallRule::query()->count())->toBe(0);
});

it('does not use the daily auto-ban cap for recommendations', function (): void {
    config()->set('filament-firewall.ai.auto_ban.mode', 'approve');
    config()->set('filament-firewall.ai.auto_ban.max_per_day', 0);
    maliciousTraffic();

    expect(app(AiReviewService::class)->run()->awaitingApproval)->toBe(1);
});

it('bans with the AI duration when an admin approves the recommendation', function (): void {
    config()->set('filament-firewall.ai.auto_ban.mode', 'approve');
    maliciousTraffic();
    app(AiReviewService::class)->run();
    $review = FirewallAiReview::query()->sole();

    livewire(ListFirewallAiReviews::class)
        ->assertTableActionHasLabel('ban', 'Approve ban', $review)
        ->assertTableActionHasLabel('dismiss', 'Reject ban', $review)
        ->assertTableActionHidden('unblock', $review)
        ->callTableAction('ban', $review);

    $rule = FirewallRule::query()->sole();

    expect($review->refresh()->status)->toBe(AiReviewStatus::Banned)
        ->and($review->reviewed_by)->toBe(auth()->id())
        ->and($rule->source)->toBe(FirewallRule::SOURCE_AI)
        ->and($rule->reason)->toStartWith('Approved AI review')
        ->and($rule->expires_at->diffInMinutes(now(), true))->toBeGreaterThan(1430)
        ->and(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeTrue();
});

it('lets an admin reject a recommended ban', function (): void {
    config()->set('filament-firewall.ai.auto_ban.mode', 'approve');
    maliciousTraffic();
    app(AiReviewService::class)->run();
    $review = FirewallAiReview::query()->sole();

    livewire(ListFirewallAiReviews::class)->callTableAction('dismiss', $review);

    expect($review->refresh()->status)->toBe(AiReviewStatus::Dismissed)
        ->and(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeFalse();
});

it('lets an admin confirm an auto-ban, which keeps it temporary', function (): void {
    maliciousTraffic();
    app(AiReviewService::class)->run();
    $review = FirewallAiReview::query()->sole();

    expect($review->status)->toBe(AiReviewStatus::AutoBanned);

    livewire(ListFirewallAiReviews::class)
        ->assertTableActionVisible('confirm', $review)
        ->assertTableActionVisible('unblock', $review)
        ->callTableAction('confirm', $review);

    expect($review->refresh()->status)->toBe(AiReviewStatus::Banned)
        ->and(FirewallRule::query()->sole()->expires_at)->not->toBeNull()
        ->and(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeTrue();
});

it('lets an admin unblock an auto-ban without allowlisting the IP', function (): void {
    maliciousTraffic();
    app(AiReviewService::class)->run();
    $review = FirewallAiReview::query()->sole();

    livewire(ListFirewallAiReviews::class)->callTableAction('unblock', $review);

    expect($review->refresh()->status)->toBe(AiReviewStatus::Unblocked)
        ->and(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeFalse()
        ->and(FilamentFirewall::withinAllowlist('203.0.113.10'))->toBeFalse()
        ->and(FirewallRule::query()->withTrashed()->where('source', FirewallRule::SOURCE_AI)->count())->toBe(0);
});

it('unblocks a permanent ban made from the review but keeps unrelated manual rules', function (): void {
    $review = FirewallAiReview::query()->create([
        'subject' => '203.0.113.10', 'ip' => '203.0.113.10', 'verdict' => AiVerdict::Malicious,
        'confidence' => 95, 'summary' => 'Env probing', 'model' => 'test',
    ]);
    FirewallRule::query()->create(['ip' => '198.51.100.9', 'action' => 'deny', 'reason' => 'Unrelated']);

    livewire(ListFirewallAiReviews::class)->callTableAction('ban', $review, data: ['duration' => 'permanent']);
    expect(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeTrue();

    livewire(ListFirewallAiReviews::class)
        ->filterTable('status', [AiReviewStatus::Banned->value])
        ->callTableAction('unblock', $review);

    expect(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeFalse()
        ->and(FilamentFirewall::withinBlocklist('198.51.100.9'))->toBeTrue()
        ->and($review->refresh()->status)->toBe(AiReviewStatus::Unblocked);
});

it('lets an admin change an auto-ban to a longer ban', function (): void {
    maliciousTraffic();
    app(AiReviewService::class)->run();
    $review = FirewallAiReview::query()->sole();

    livewire(ListFirewallAiReviews::class)
        ->assertTableActionHasLabel('ban', 'Change ban', $review)
        ->callTableAction('ban', $review, data: ['duration' => '43200']);

    expect(FirewallRule::query()->where('source', FirewallRule::SOURCE_AI)->sole()->expires_at->diffInDays(now(), true))->toBeGreaterThan(29)
        ->and($review->refresh()->status)->toBe(AiReviewStatus::Banned);
});

it('lists everything that needs a human decision by default and counts it in the badge', function (): void {
    $make = fn (string $ip, AiReviewStatus $status): FirewallAiReview => FirewallAiReview::query()->create([
        'subject' => $ip, 'ip' => $ip, 'verdict' => AiVerdict::Malicious, 'confidence' => 95,
        'summary' => 'x', 'model' => 'test', 'status' => $status,
    ]);
    $pending = $make('203.0.113.1', AiReviewStatus::Pending);
    $awaiting = $make('203.0.113.2', AiReviewStatus::AwaitingApproval);
    $autoBanned = $make('203.0.113.3', AiReviewStatus::AutoBanned);
    $done = $make('203.0.113.4', AiReviewStatus::Banned);

    livewire(ListFirewallAiReviews::class)
        ->assertCanSeeTableRecords([$pending, $awaiting, $autoBanned])
        ->assertCanNotSeeTableRecords([$done]);

    expect(FirewallAiReviewResource::getNavigationBadge())->toBe('3');
});

it('approves several recommended bans at once', function (): void {
    $make = fn (string $ip): FirewallAiReview => FirewallAiReview::query()->create([
        'subject' => $ip, 'ip' => $ip, 'verdict' => AiVerdict::Malicious, 'confidence' => 95,
        'summary' => 'x', 'model' => 'test', 'status' => AiReviewStatus::AwaitingApproval,
    ]);
    $first = $make('203.0.113.1');
    $second = $make('203.0.113.2');

    livewire(ListFirewallAiReviews::class)->callTableBulkAction('banSelected', [$first, $second], data: ['duration' => '10080']);

    expect(FirewallRule::query()->where('source', FirewallRule::SOURCE_AI)->count())->toBe(2)
        ->and($first->refresh()->status)->toBe(AiReviewStatus::Banned);
});
