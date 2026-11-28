<?php

declare(strict_types=1);

use Filament\Facades\Filament;
use Filament\Panel;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use SolutionForest\FilamentFirewall\Enums\FirewallMode;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Events\FirewallBlocked;
use SolutionForest\FilamentFirewall\Facades\FilamentFirewall;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallEventResource;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallRuleResource;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;
use SolutionForest\FilamentFirewall\Listeners\HandleLoginLockedOut;
use SolutionForest\FilamentFirewall\Middleware\AllowlistFirewall;
use SolutionForest\FilamentFirewall\Middleware\ProtectWithFirewall;
use SolutionForest\FilamentFirewall\Middleware\SecurityHeaders;
use SolutionForest\FilamentFirewall\Middleware\WhitelistRangeMiddleware;
use SolutionForest\FilamentFirewall\Models\FirewallEvent;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Support\IpAddress;
use SolutionForest\FilamentFirewall\Tests\Fixtures\TestUser;

beforeEach(function (): void {
    Cache::flush();
    config()->set('filament-firewall.bypass.ips', ['127.0.0.1', '::1']);
    config()->set('filament-firewall.trusted_proxies', []);
    config()->set('filament-firewall.rate_limit.enabled', false);
});

it('canonicalizes IPv4, IPv6, and IPv4-mapped IPv6 addresses and walks trusted X-Forwarded-For chains safely', function (): void {
    expect(IpAddress::normalize('::ffff:203.0.113.5'))->toBe('203.0.113.5')
        ->and(IpAddress::normalize('2001:0DB8:0000::0001'))->toBe('2001:db8::1')
        ->and(IpAddress::formatCidr('2001:0DB8::1', 64))->toBe('2001:db8::1/64')
        ->and(IpAddress::matches('2001:db8::abcd', ['2001:db8::/64']))->toBeTrue()
        ->and(IpAddress::matches('203.0.113.42', ['203.0.113.0/24']))->toBeTrue();

    expect(fn () => IpAddress::formatCidr('203.0.113.1', 33))->toThrow(InvalidArgumentException::class);

    // Proxy-aware extraction walks right-to-left past trusted proxies and ignores client-spoofed prefix.
    config()->set('filament-firewall.trusted_proxies', ['10.0.0.0/8']);
    $req = Request::create('/test', 'GET', server: [
        'REMOTE_ADDR' => '10.0.0.5',
        'HTTP_X_FORWARDED_FOR' => '1.2.3.4, 198.51.100.77, 10.0.0.2',
    ]);

    expect(IpAddress::fromRequest($req))->toBe('198.51.100.77');
});

it('caches compiled CIDR rules with zero DB queries on hot paths and invalidates immediately when rules change', function (): void {
    Route::middleware(ProtectWithFirewall::class)->get('/ffw-cache-test', fn () => 'ok');

    // Warm the rule cache
    $this->get('/ffw-cache-test', ['REMOTE_ADDR' => '203.0.113.10'])->assertOk();

    // Subsequent requests hit Cache ONLY — zero SQL queries!
    DB::enableQueryLog();
    DB::flushQueryLog();
    $this->get('/ffw-cache-test', ['REMOTE_ADDR' => '203.0.113.10'])->assertOk();
    expect(DB::getQueryLog())->toBe([]);
    DB::disableQueryLog();

    // Adding a Deny CIDR invalidates cache immediately
    $rule = FirewallRule::query()->create([
        'ip' => '203.0.113.0',
        'prefix_size' => 24,
        'action' => RuleAction::Deny,
    ]);

    $this->get('/ffw-cache-test', ['REMOTE_ADDR' => '203.0.113.10'])->assertForbidden();

    // Adding an explicit Allow rule for a single IP inside that CIDR overrides the Deny
    FirewallRule::query()->create([
        'ip' => '203.0.113.10',
        'action' => RuleAction::Allow,
    ]);

    $this->get('/ffw-cache-test', ['REMOTE_ADDR' => '203.0.113.10'])->assertOk();

    // Deleting the rule also invalidates cache cleanly
    $rule->delete();
    $this->get('/ffw-cache-test', ['REMOTE_ADDR' => '203.0.113.99'])->assertOk();
});

it('supports Allowlist mode (and v4 WhitelistRangeMiddleware alias) for IPv4 and IPv6', function (): void {
    Route::middleware(AllowlistFirewall::class)->get('/ffw-allowlist', fn () => 'secret');
    Route::middleware(WhitelistRangeMiddleware::class)->get('/ffw-legacy-alias', fn () => 'secret');

    // Unlisted IPv4 & IPv6 blocked with 403
    $this->get('/ffw-allowlist', ['REMOTE_ADDR' => '198.51.100.9'])->assertForbidden();
    $this->get('/ffw-legacy-alias', ['REMOTE_ADDR' => '2001:db8:abcd::1'])->assertForbidden();

    // Bypassed localhost allowed
    $this->get('/ffw-allowlist', ['REMOTE_ADDR' => '127.0.0.1'])->assertOk();

    // Explicitly allowlisted IPv6 CIDR allowed
    FirewallRule::query()->create([
        'ip' => '2001:db8:abcd::',
        'prefix_size' => 48,
        'action' => RuleAction::Allow,
    ]);

    $this->get('/ffw-legacy-alias', ['REMOTE_ADDR' => '2001:db8:abcd::1'])->assertOk();
});

it('blocks scanner probes cheaply without Set-Cookie, auto-bans repeat offenders, and supports CLI unban and cleanup', function (): void {
    Event::fake([FirewallBlocked::class]);

    config()->set('filament-firewall.auto_ban.threshold', 3);
    config()->set('filament-firewall.auto_ban.window_minutes', 10);
    config()->set('filament-firewall.auto_ban.duration_minutes', 60);

    Route::middleware(ProtectWithFirewall::class)->any('/{any?}', fn () => 'ok')->where('any', '.*');

    // Legitimate paths & .well-known bypass stay 200
    $this->get('/about', ['REMOTE_ADDR' => '198.51.100.50'])->assertOk();
    $this->get('/.well-known/acme-challenge/token', ['REMOTE_ADDR' => '198.51.100.50'])->assertOk();

    // 3 scanner probes return 404 with zero cookies and trigger auto-ban on the 3rd strike
    $probe1 = $this->get('/wp-login.php', ['REMOTE_ADDR' => '198.51.100.50'])->assertNotFound();
    expect($probe1->headers->getCookies())->toBe([]);
    $this->get('/.env', ['REMOTE_ADDR' => '198.51.100.50'])->assertNotFound();
    $this->get('/.git/config', ['REMOTE_ADDR' => '198.51.100.50'])->assertNotFound();

    // Now even normal /about requests from that IP are blocked with 403!
    $this->get('/about', ['REMOTE_ADDR' => '198.51.100.50'])->assertForbidden();

    // Persisted auto-ban rule exists in DB
    expect(FirewallRule::query()->where('ip', '198.51.100.50')->where('source', FirewallRule::SOURCE_AUTO_BAN)->exists())->toBeTrue();
    Event::assertDispatched(FirewallBlocked::class);

    // Emergency CLI unban clears both cache ban and DB rule
    $this->artisan('filament-firewall:unban', ['ip' => '198.51.100.50'])->assertSuccessful();
    $this->get('/about', ['REMOTE_ADDR' => '198.51.100.50'])->assertOk();

    // Expired rules & old events are pruned by filament-firewall:cleanup
    FirewallRule::query()->create([
        'ip' => '198.51.100.88',
        'action' => RuleAction::Deny,
        'expires_at' => now()->subMinute(),
    ]);
    FirewallEvent::query()->create([
        'ip' => '198.51.100.88',
        'reason' => FirewallEvent::REASON_PROBE,
        'method' => 'GET',
        'path' => '/wp-login.php',
        'status_code' => 404,
        'created_at' => now()->subDays(45),
    ]);

    $this->artisan('filament-firewall:cleanup', ['--days' => 30])->assertSuccessful();

    expect(FirewallRule::query()->where('ip', '198.51.100.88')->exists())->toBeFalse()
        ->and(FirewallEvent::query()->where('ip', '198.51.100.88')->exists())->toBeFalse();
});

it('enforces origin rate limits and adds security headers without breaking existing CSP frame-ancestors', function (): void {
    config()->set('filament-firewall.rate_limit.enabled', true);
    config()->set('filament-firewall.rate_limit.max_attempts', 2);
    config()->set('filament-firewall.rate_limit.decay_seconds', 60);

    Route::middleware([ProtectWithFirewall::class, SecurityHeaders::class])->get('/ffw-limited', fn () => 'ok');
    Route::middleware([SecurityHeaders::class])->get('/ffw-iframe', fn () => response('preview', 200, [
        'Content-Security-Policy' => "frame-ancestors 'self' https://admin.example.test",
    ]));

    $first = $this->get('https://example.test/ffw-limited', ['REMOTE_ADDR' => '198.51.100.20'])->assertOk();
    expect($first->headers->get('X-Content-Type-Options'))->toBe('nosniff')
        ->and($first->headers->get('Referrer-Policy'))->toBe('strict-origin-when-cross-origin')
        ->and($first->headers->get('X-Frame-Options'))->toBe('SAMEORIGIN')
        ->and($first->headers->get('Strict-Transport-Security'))->toContain('max-age=');

    $this->get('https://example.test/ffw-limited', ['REMOTE_ADDR' => '198.51.100.20'])->assertOk();
    $this->get('https://example.test/ffw-limited', ['REMOTE_ADDR' => '198.51.100.20'])->assertStatus(429);

    // CSP frame-ancestors is preserved without injecting a conflicting X-Frame-Options header
    $preview = $this->get('https://example.test/ffw-iframe')->assertOk();
    expect($preview->headers->has('X-Frame-Options'))->toBeFalse()
        ->and($preview->headers->get('Content-Security-Policy'))->toContain('frame-ancestors');
});

it('isolates per-site/multi-tenant scopes, prevents self-lockout, and integrates with LoginLockedOut events', function (): void {
    // Global rule blocks both sites; site:1 rule blocks ONLY site:1
    FirewallRule::query()->create([
        'scope' => 'site:1',
        'ip' => '203.0.113.70',
        'action' => RuleAction::Deny,
    ]);

    FilamentFirewall::resolveScopeUsing(static fn (Request $req): ?string => is_string($req->header('X-Site-Scope')) ? $req->header('X-Site-Scope') : null);

    Route::middleware(ProtectWithFirewall::class)->get('/ffw-scoped', fn () => 'ok');

    $this->get('/ffw-scoped', ['REMOTE_ADDR' => '203.0.113.70', 'X-Site-Scope' => 'site:1'])->assertForbidden();
    $this->get('/ffw-scoped', ['REMOTE_ADDR' => '203.0.113.70', 'X-Site-Scope' => 'site:2'])->assertOk();

    // Self-lockout detection refuses blocking current client IP
    $adminReq = Request::create('/admin', 'POST', server: ['REMOTE_ADDR' => '198.51.100.99']);
    expect(FilamentFirewall::wouldLockOutCurrentRequest('198.51.100.0', 24, null, $adminReq))->toBeTrue()
        ->and(FilamentFirewall::wouldLockOutCurrentRequest('203.0.113.0', 24, null, $adminReq))->toBeFalse();

    // Soft LoginGuard bridge auto-bans IP when LoginLockedOut event fires
    $fakeEvent = new class('203.0.113.200', 'victim@example.test', 15)
    {
        public function __construct(public string $ip, public string $email, public int $minutes) {}
    };

    app(HandleLoginLockedOut::class)->handle($fakeEvent);
    expect(FilamentFirewall::withinBlocklist('203.0.113.200'))->toBeTrue();
});

it('supports multi-panel registration, per-panel authorization callbacks, custom auth guards, and panel scoping', function (): void {
    config()->set('auth.guards.ops', [
        'driver' => 'session',
        'provider' => 'users',
    ]);

    $superAdmin = TestUser::query()->create([
        'name' => 'Super',
        'email' => 'super@example.test',
        'password' => bcrypt('secret'),
        'is_super_admin' => true,
    ]);
    $editor = TestUser::query()->create([
        'name' => 'Editor',
        'email' => 'editor@example.test',
        'password' => bcrypt('secret'),
        'is_super_admin' => false,
    ]);

    FirewallRule::query()->create(['scope' => 'site:1', 'ip' => '203.0.113.1', 'action' => RuleAction::Deny]);
    FirewallRule::query()->create(['scope' => 'site:2', 'ip' => '203.0.113.2', 'action' => RuleAction::Deny]);

    $opsPanel = Panel::make()
        ->id('ops')
        ->path('ops')
        ->authGuard('ops')
        ->plugin(
            FilamentFirewallPlugin::make()
                ->protectPanel(FirewallMode::Protect, securityHeaders: true)
                ->authorizeViewUsing(static fn (Authenticatable $user): bool => (bool) ($user instanceof TestUser && $user->is_super_admin))
                ->scopeUsing(static fn (): string => 'site:1'),
        );

    $plainPanel = Panel::make()
        ->id('plain')
        ->path('plain');

    Filament::registerPanel($opsPanel);
    Filament::registerPanel($plainPanel);

    // Plain panel has no firewall plugin or resources leaked onto it
    Filament::setCurrentPanel($plainPanel);
    expect(FilamentFirewallPlugin::current())->toBeNull()
        ->and($plainPanel->getResources())->not->toContain(FirewallRuleResource::class);

    // Ops panel respects custom `ops` guard, per-panel authorization, and `site:1` scope
    Filament::setCurrentPanel($opsPanel);
    expect($opsPanel->getResources())->toContain(FirewallRuleResource::class, FirewallEventResource::class);

    Auth::guard('web')->logout();
    Auth::guard('ops')->login($editor);
    expect(FirewallRuleResource::canAccess())->toBeFalse()
        ->and(FirewallEventResource::canAccess())->toBeFalse();

    Auth::guard('ops')->login($superAdmin);
    expect(FirewallRuleResource::canAccess())->toBeTrue()
        ->and(FirewallRuleResource::canCreate())->toBeTrue()
        ->and(FirewallEventResource::canAccess())->toBeTrue()
        ->and(FirewallRuleResource::getEloquentQuery()->pluck('ip')->all())->toBe(['203.0.113.1']);
});
