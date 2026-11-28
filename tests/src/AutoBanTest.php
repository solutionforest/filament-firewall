<?php

declare(strict_types=1);

use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Route;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Facades\FilamentFirewall;
use SolutionForest\FilamentFirewall\Middleware\ProtectWithFirewall;
use SolutionForest\FilamentFirewall\Models\FirewallEvent;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Services\AutoBanService;
use SolutionForest\FilamentFirewall\Services\RuleRepository;

beforeEach(function (): void {
    Cache::flush();
    config()->set('filament-firewall.bypass.ips', ['127.0.0.1', '::1']);
    config()->set('filament-firewall.trusted_proxies', []);
    config()->set('filament-firewall.rate_limit.enabled', false);
    config()->set('filament-firewall.auto_ban.threshold', 3);

    Route::middleware(ProtectWithFirewall::class)->any('/{any?}', fn () => 'ok')->where('any', '.*');
});

it('bans IPv6 attackers per /64 so rotating addresses cannot dodge strikes', function (): void {
    $this->get('/wp-login.php', ['REMOTE_ADDR' => '2001:db8:1:2::1'])->assertNotFound();
    $this->get('/.env', ['REMOTE_ADDR' => '2001:db8:1:2::2'])->assertNotFound();
    $this->get('/.git/config', ['REMOTE_ADDR' => '2001:db8:1:2::3'])->assertNotFound();

    $this->get('/about', ['REMOTE_ADDR' => '2001:db8:1:2:ffff::9'])->assertForbidden();
    $this->get('/about', ['REMOTE_ADDR' => '2001:db8:1:3::1'])->assertOk();

    $rule = FirewallRule::query()->where('source', FirewallRule::SOURCE_AUTO_BAN)->sole();
    expect($rule->ip)->toBe('2001:db8:1:2::')->and($rule->prefix_size)->toBe(64);

    // Events are deduped per /64 too.
    expect(FirewallEvent::query()->where('reason', FirewallEvent::REASON_PROBE)->count())->toBe(1);
});

it('keeps temporary bans out of the compiled per-request deny list and re-hydrates them after a cache flush', function (): void {
    FilamentFirewall::ban('203.0.113.50', 60, 'test', FirewallRule::SOURCE_AUTO_BAN);
    FilamentFirewall::ban('203.0.113.51', 60, 'test', FirewallRule::SOURCE_LOGINGUARD);
    FirewallRule::query()->create(['ip' => '203.0.113.60', 'action' => RuleAction::Deny]);

    expect(app(RuleRepository::class)->activeCidrs()['deny'])->toBe(['203.0.113.60']);

    $this->get('/about', ['REMOTE_ADDR' => '203.0.113.50'])->assertForbidden();

    // Simulate cache flush / eviction: the DB row remains the source of truth.
    Cache::flush();

    $this->get('/about', ['REMOTE_ADDR' => '203.0.113.50'])->assertForbidden();
    $this->get('/about', ['REMOTE_ADDR' => '203.0.113.51'])->assertForbidden();
    $this->get('/about', ['REMOTE_ADDR' => '203.0.113.60'])->assertForbidden();
    $this->get('/about', ['REMOTE_ADDR' => '203.0.113.99'])->assertOk();
});

it('removes the cache ban immediately when an admin deletes a persisted ban row', function (): void {
    FilamentFirewall::ban('203.0.113.52', 60, 'test', FirewallRule::SOURCE_AUTO_BAN);

    FirewallRule::query()->where('ip', '203.0.113.52')->sole()->delete();

    $this->get('/about', ['REMOTE_ADDR' => '203.0.113.52'])->assertOk();
});

it('caps persisted ban rows, pruning expired rows first', function (): void {
    config()->set('filament-firewall.auto_ban.max_persisted', 3);

    $expired = FirewallRule::query()->create([
        'ip' => '198.51.100.200',
        'action' => RuleAction::Deny,
        'source' => FirewallRule::SOURCE_AUTO_BAN,
        'expires_at' => now()->subMinute(),
    ]);
    $manual = FirewallRule::query()->create(['ip' => '198.51.100.201', 'action' => RuleAction::Deny]);

    foreach (range(1, 4) as $i) {
        app(AutoBanService::class)->ban("198.51.100.{$i}", 10 + $i);
    }

    $remaining = FirewallRule::query()->withTrashed()->whereIn('source', FirewallRule::banSources())->orderBy('ip')->pluck('ip')->all();

    expect($remaining)->toBe(['198.51.100.2', '198.51.100.3', '198.51.100.4'])
        ->and(FirewallRule::query()->whereKey($expired->id)->exists())->toBeFalse()
        ->and(FirewallRule::query()->whereKey($manual->id)->exists())->toBeTrue();
});

it('caps event inserts per minute across all IPs', function (): void {
    config()->set('filament-firewall.events.max_per_minute', 2);
    config()->set('filament-firewall.auto_ban.enabled', false);

    foreach (range(1, 5) as $i) {
        $this->get('/wp-login.php', ['REMOTE_ADDR' => "198.51.100.{$i}"])->assertNotFound();
    }

    expect(FirewallEvent::query()->count())->toBe(2);
});

it('schedules the cleanup command by default', function (): void {
    $commands = collect(app(Schedule::class)->events())->map(static fn ($event): string => (string) $event->command);

    expect($commands->contains(static fn (string $command): bool => str_contains($command, 'filament-firewall:cleanup')))->toBeTrue();
});

it('only unbans the requested scope and never deletes manual deny rules', function (): void {
    FilamentFirewall::ban('203.0.113.80', 60, 'global ban', FirewallRule::SOURCE_AUTO_BAN);
    FilamentFirewall::ban('203.0.113.80', 60, 'site ban', FirewallRule::SOURCE_AUTO_BAN, 'site:1');
    FilamentFirewall::ban('203.0.113.80', 60, 'other site ban', FirewallRule::SOURCE_AUTO_BAN, 'site:2');
    $manual = FirewallRule::query()->create(['ip' => '203.0.113.80', 'action' => RuleAction::Deny, 'reason' => 'manual']);

    // Scoped unban leaves the global cache ban and other tenants intact.
    expect(FilamentFirewall::unban('203.0.113.80', 'site:1'))->toBe(1);
    expect(app(AutoBanService::class)->isBanned('203.0.113.80'))->toBeTrue()
        ->and(app(AutoBanService::class)->isBanned('203.0.113.80', 'site:2'))->toBeTrue()
        ->and(FirewallRule::query()->where('scope', 'site:2')->exists())->toBeTrue();

    // Global unban only removes global temporary-ban rows, never site rows nor the manual rule.
    expect(FilamentFirewall::unban('203.0.113.80'))->toBe(1);
    expect(FirewallRule::query()->where('scope', 'site:2')->exists())->toBeTrue()
        ->and(FirewallRule::query()->whereKey($manual->id)->exists())->toBeTrue()
        ->and(app(AutoBanService::class)->isBanned('203.0.113.80'))->toBeFalse()
        ->and(FilamentFirewall::withinBlocklist('203.0.113.80'))->toBeTrue();
});

it('unbans an IPv6 /64 ban by any address inside it', function (): void {
    FilamentFirewall::ban('2001:db8:5:6::1', 60);

    expect(FilamentFirewall::withinBlocklist('2001:db8:5:6::abcd'))->toBeTrue()
        ->and(FilamentFirewall::unban('2001:db8:5:6::abcd'))->toBe(1)
        ->and(FilamentFirewall::withinBlocklist('2001:db8:5:6::1'))->toBeFalse();
});

it('never auto-bans a trusted proxy or load balancer, which would block every visitor', function (): void {
    config()->set('filament-firewall.trusted_proxies', ['10.0.0.0/8']);

    // Requests arrive from the load balancer without a forwarded client IP.
    foreach (['/wp-login.php', '/.env', '/.git/config', '/xmlrpc.php'] as $probe) {
        $this->get($probe, ['REMOTE_ADDR' => '10.0.0.7'])->assertNotFound();
    }

    $this->get('/about', ['REMOTE_ADDR' => '10.0.0.7'])->assertOk();
    expect(FirewallRule::query()->where('source', FirewallRule::SOURCE_AUTO_BAN)->count())->toBe(0);
});
