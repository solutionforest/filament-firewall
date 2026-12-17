<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Route;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Facades\FilamentFirewall;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;
use SolutionForest\FilamentFirewall\Middleware\AllowlistFirewall;
use SolutionForest\FilamentFirewall\Middleware\ProtectPanelWithFirewall;
use SolutionForest\FilamentFirewall\Middleware\ProtectWithFirewall;
use SolutionForest\FilamentFirewall\Models\FirewallRule;

beforeEach(function (): void {
    Cache::flush();
    config()->set('filament-firewall.bypass.ips', []);
    config()->set('filament-firewall.rate_limit.enabled', false);

    // One codebase, one scope per subdomain.
    FilamentFirewall::resolveScopeUsing(static fn (Request $request): string => 'host:'.$request->getHost());

    Route::middleware(ProtectWithFirewall::class)->get('/sub-protect', fn () => 'ok');
    Route::middleware(AllowlistFirewall::class)->get('/sub-allow', fn () => 'ok');
});

afterEach(fn () => FilamentFirewall::resolveScopeUsing(null));

it('applies deny rules only on the subdomain they are scoped to', function (): void {
    FirewallRule::query()->create(['scope' => 'host:a.example.test', 'ip' => '203.0.113.10', 'action' => RuleAction::Deny]);

    $server = ['REMOTE_ADDR' => '203.0.113.10'];

    $this->get('http://a.example.test/sub-protect', $server)->assertForbidden();
    $this->get('http://b.example.test/sub-protect', $server)->assertOk();
    $this->get('http://c.example.test/sub-protect', $server)->assertOk();
});

it('keeps allowlists independent per subdomain', function (): void {
    FirewallRule::query()->create(['scope' => 'host:b.example.test', 'ip' => '198.51.100.0', 'prefix_size' => 24, 'action' => RuleAction::Allow]);

    $server = ['REMOTE_ADDR' => '198.51.100.20'];

    $this->get('http://b.example.test/sub-allow', $server)->assertOk();
    $this->get('http://a.example.test/sub-allow', $server)->assertForbidden();
});

it('still applies global (unscoped) rules on every subdomain', function (): void {
    FirewallRule::query()->create(['scope' => null, 'ip' => '192.0.2.5', 'action' => RuleAction::Deny]);

    foreach (['a', 'b', 'c'] as $sub) {
        $this->get("http://{$sub}.example.test/sub-protect", ['REMOTE_ADDR' => '192.0.2.5'])->assertForbidden();
    }
});

it('keeps temporary bans per subdomain', function (): void {
    FilamentFirewall::ban('203.0.113.99', 30, scope: 'host:c.example.test');

    $this->get('http://c.example.test/sub-protect', ['REMOTE_ADDR' => '203.0.113.99'])->assertForbidden();
    $this->get('http://a.example.test/sub-protect', ['REMOTE_ADDR' => '203.0.113.99'])->assertOk();
});

it('scopes panel requests by host through the plugin scopeUsing()', function (): void {
    FirewallRule::query()->create(['scope' => 'host:a.example.test', 'ip' => '203.0.113.11', 'action' => RuleAction::Deny]);
    FilamentFirewallPlugin::get()->scopeUsing(static fn (): string => 'host:'.request()->getHost());

    Route::middleware(['panel:admin', ProtectPanelWithFirewall::class])->get('/admin/ffw-sub', fn () => 'ok');

    $server = ['REMOTE_ADDR' => '203.0.113.11'];

    $this->get('http://a.example.test/admin/ffw-sub', $server)->assertForbidden();
    $this->get('http://b.example.test/admin/ffw-sub', $server)->assertOk();
});
