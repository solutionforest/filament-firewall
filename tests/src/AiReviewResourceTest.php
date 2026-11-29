<?php

declare(strict_types=1);

use Filament\Facades\Filament;
use Illuminate\Support\Facades\Cache;
use SolutionForest\FilamentFirewall\Ai\FirewallReviewAgent;
use SolutionForest\FilamentFirewall\Enums\AiReviewStatus;
use SolutionForest\FilamentFirewall\Enums\AiVerdict;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Facades\FilamentFirewall;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallAiReviewResource;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallAiReviewResource\Pages\ListFirewallAiReviews;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallEventResource\Pages\ListFirewallEvents;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;
use SolutionForest\FilamentFirewall\Models\FirewallAiReview;
use SolutionForest\FilamentFirewall\Models\FirewallEvent;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Tests\Fixtures\TestUser;

use function Pest\Livewire\livewire;

beforeEach(function (): void {
    Cache::flush();
    config()->set('filament-firewall.bypass.ips', ['127.0.0.1', '::1']);
    config()->set('filament-firewall.ai.enabled', true);
    config()->set('ai.default', 'openai');

    $this->actingAs(TestUser::query()->create([
        'name' => 'Admin',
        'email' => 'admin@example.test',
        'password' => bcrypt('secret'),
        'is_super_admin' => true,
    ]));

    Filament::setCurrentPanel(Filament::getPanel('admin'));
    FilamentFirewallPlugin::get()->authorizeManageUsing(static fn (): bool => true);
});

function aiReview(array $attributes = []): FirewallAiReview
{
    return FirewallAiReview::query()->create([
        'subject' => '203.0.113.10',
        'ip' => '203.0.113.10',
        'verdict' => AiVerdict::Malicious,
        'confidence' => 92,
        'summary' => 'Scanner probing for .env files',
        'evidence' => ['12 probe hits'],
        'model' => 'laravel_ai:openai',
        'event_count' => 12,
        ...$attributes,
    ]);
}

it('is hidden while AI is disabled', function (): void {
    config()->set('filament-firewall.ai.enabled', false);

    expect(FirewallAiReviewResource::canAccess())->toBeFalse();

    config()->set('filament-firewall.ai.enabled', true);

    expect(FirewallAiReviewResource::canAccess())->toBeTrue();
});

it('can be turned off per panel', function (): void {
    FilamentFirewallPlugin::get()->aiReviewsResource(false);

    expect(FirewallAiReviewResource::canAccess())->toBeFalse();
});

it('lists pending reviews with the AI score badge and a pending count badge', function (): void {
    $pending = aiReview();
    $done = aiReview(['ip' => '203.0.113.11', 'subject' => '203.0.113.11', 'status' => AiReviewStatus::Dismissed]);

    livewire(ListFirewallAiReviews::class)
        ->assertSuccessful()
        ->assertCanSeeTableRecords([$pending])
        ->assertCanNotSeeTableRecords([$done])
        ->assertSee('Malicious 92%')
        ->assertSee('Scanner probing for .env files');

    expect(FirewallAiReviewResource::getNavigationBadge())->toBe('1');
});

it('bans the subject with a manual deny rule', function (): void {
    $review = aiReview();

    livewire(ListFirewallAiReviews::class)->callTableAction('ban', $review, data: ['duration' => 'permanent']);

    expect($review->refresh()->status)->toBe(AiReviewStatus::Banned)
        ->and($review->reviewed_by)->toBe(auth()->id())
        ->and(FirewallRule::query()->where('source', FirewallRule::SOURCE_MANUAL)->sole()->ip)->toBe('203.0.113.10')
        ->and(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeTrue();
});

it('bans an IPv6 subject as its whole network', function (): void {
    $review = aiReview(['subject' => '2001:db8:1:2::/64', 'ip' => '2001:db8:1:2::5']);

    livewire(ListFirewallAiReviews::class)->callTableAction('ban', $review, data: ['duration' => 'permanent']);

    $rule = FirewallRule::query()->sole();
    expect($rule->ip)->toBe('2001:db8:1:2::')
        ->and($rule->prefix_size)->toBe(64)
        ->and(FilamentFirewall::withinBlocklist('2001:db8:1:2::99'))->toBeTrue();
});

it('refuses to ban the admin\'s own IP', function (): void {
    config()->set('filament-firewall.bypass.ips', []);
    $review = aiReview(['subject' => '127.0.0.1', 'ip' => '127.0.0.1']);

    livewire(ListFirewallAiReviews::class)
        ->callTableAction('ban', $review)
        ->assertNotified('Refused self-lockout');

    expect(FirewallRule::query()->count())->toBe(0)
        ->and($review->refresh()->status)->toBe(AiReviewStatus::Pending);
});

it('allows the IP and lifts an AI auto-ban', function (): void {
    FilamentFirewall::ban('203.0.113.10', 60, 'AI review', FirewallRule::SOURCE_AI);
    $review = aiReview(['status' => AiReviewStatus::AutoBanned]);

    livewire(ListFirewallAiReviews::class)
        ->filterTable('status', AiReviewStatus::AutoBanned->value)
        ->callTableAction('allow', $review);

    expect($review->refresh()->status)->toBe(AiReviewStatus::Allowed)
        ->and(FilamentFirewall::withinBlocklist('203.0.113.10'))->toBeFalse()
        ->and(FilamentFirewall::withinAllowlist('203.0.113.10'))->toBeTrue()
        ->and(FirewallRule::query()->where('action', RuleAction::Allow->value)->count())->toBe(1);
});

it('labels appeal actions Approve and Reject and rejects appeals', function (): void {
    $appeal = aiReview(['kind' => FirewallAiReview::KIND_APPEAL, 'message' => 'I was just reading the blog', 'verdict' => AiVerdict::Benign]);

    livewire(ListFirewallAiReviews::class)
        ->assertTableActionHasLabel('allow', 'Approve', $appeal)
        ->assertTableActionHasLabel('dismiss', 'Reject', $appeal)
        ->callTableAction('dismiss', $appeal);

    expect($appeal->refresh()->status)->toBe(AiReviewStatus::Rejected);
});

it('dismisses traffic reviews', function (): void {
    $review = aiReview();

    livewire(ListFirewallAiReviews::class)->callTableAction('dismiss', $review);

    expect($review->refresh()->status)->toBe(AiReviewStatus::Dismissed);
});

it('bans selected reviews in bulk', function (): void {
    $first = aiReview();
    $second = aiReview(['subject' => '203.0.113.11', 'ip' => '203.0.113.11']);

    livewire(ListFirewallAiReviews::class)->callTableBulkAction('banSelected', [$first, $second], data: ['duration' => 'permanent']);

    expect(FirewallRule::query()->count())->toBe(2)
        ->and($first->refresh()->status)->toBe(AiReviewStatus::Banned)
        ->and($second->refresh()->status)->toBe(AiReviewStatus::Banned);
});

it('hides decision actions from viewers without manage permission', function (): void {
    FilamentFirewallPlugin::get()->authorizeManageUsing(static fn (): bool => false);
    $review = aiReview();

    livewire(ListFirewallAiReviews::class)
        ->assertTableActionHidden('ban', $review)
        ->assertTableActionHidden('allow', $review)
        ->assertTableActionHidden('dismiss', $review)
        ->assertTableActionVisible('view', $review);
});

it('only lists reviews of the panel scope', function (): void {
    FilamentFirewallPlugin::get()->scopeUsing(static fn (): string => 'site:1');
    $mine = aiReview(['scope' => 'site:1']);
    $other = aiReview(['scope' => 'site:2']);
    $global = aiReview(['scope' => null]);

    livewire(ListFirewallAiReviews::class)
        ->assertCanSeeTableRecords([$mine])
        ->assertCanNotSeeTableRecords([$other, $global]);
});

it('asks the AI about a blocked request from the events list', function (): void {
    foreach (range(1, 2) as $i) {
        FirewallEvent::query()->create([
            'ip' => '203.0.113.20', 'reason' => FirewallEvent::REASON_PROBE, 'method' => 'GET',
            'path' => '/wp-login.php', 'status_code' => 404, 'created_at' => now()->subHours(3),
        ]);
    }

    FirewallReviewAgent::fake([['results' => [
        ['id' => 's1', 'verdict' => 'malicious', 'confidence' => 88, 'summary' => 'WordPress login probing', 'evidence' => ['2 wp-login hits']],
    ]]]);

    livewire(ListFirewallEvents::class)
        ->callTableAction('askAi', FirewallEvent::query()->first())
        ->assertNotified('AI: Malicious 88%');

    $review = FirewallAiReview::query()->sole();
    expect($review->ip)->toBe('203.0.113.20')
        ->and($review->event_count)->toBe(2)
        ->and($review->status)->toBe(AiReviewStatus::Pending)
        ->and(FilamentFirewall::withinBlocklist('203.0.113.20'))->toBeFalse();
});

it('shows the AI error when Ask AI fails', function (): void {
    FirewallEvent::query()->create([
        'ip' => '203.0.113.20', 'reason' => FirewallEvent::REASON_PROBE, 'method' => 'GET',
        'path' => '/.env', 'status_code' => 404, 'created_at' => now(),
    ]);
    FirewallReviewAgent::fake(fn () => throw new RuntimeException('quota exceeded'));

    livewire(ListFirewallEvents::class)
        ->callTableAction('askAi', FirewallEvent::query()->first())
        ->assertNotified('AI review failed');

    expect(FirewallAiReview::query()->count())->toBe(0);
});

it('hides Ask AI while AI is disabled', function (): void {
    config()->set('filament-firewall.ai.enabled', false);
    $event = FirewallEvent::query()->create([
        'ip' => '203.0.113.20', 'reason' => FirewallEvent::REASON_PROBE, 'method' => 'GET',
        'path' => '/.env', 'status_code' => 404, 'created_at' => now(),
    ]);

    livewire(ListFirewallEvents::class)->assertTableActionHidden('askAi', $event);
});
