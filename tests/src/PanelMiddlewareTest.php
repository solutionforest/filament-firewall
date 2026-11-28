<?php

declare(strict_types=1);

use Filament\Facades\Filament;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Route;
use SolutionForest\FilamentFirewall\Enums\FirewallMode;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Facades\FilamentFirewall;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;
use SolutionForest\FilamentFirewall\Middleware\AllowlistPanelFirewall;
use SolutionForest\FilamentFirewall\Middleware\ProtectPanelWithFirewall;
use SolutionForest\FilamentFirewall\Middleware\ProtectWithFirewall;
use SolutionForest\FilamentFirewall\Models\FirewallRule;

beforeEach(function (): void {
    Cache::flush();
    config()->set('filament-firewall.bypass.ips', ['127.0.0.1', '::1']);
    config()->set('filament-firewall.rate_limit.enabled', false);
});

it('registers panel-aware middleware from protectPanel()', function (): void {
    $panel = Filament::getPanel('admin');

    FilamentFirewallPlugin::make()->protectPanel(FirewallMode::Allowlist)->register($panel);
    expect($panel->getMiddleware())->toContain(AllowlistPanelFirewall::class);
});

it('evaluates protectPanel() requests with the panel scopeUsing() instead of the global resolver', function (): void {
    FirewallRule::query()->create(['scope' => 'site:7', 'ip' => '203.0.113.77', 'action' => RuleAction::Deny]);

    // Global resolver points elsewhere; the panel's own scope must win.
    FilamentFirewall::resolveScopeUsing(static fn (Request $request): ?string => 'site:other');
    FilamentFirewallPlugin::get()->scopeUsing(static fn (): string => 'site:7');

    Route::middleware(['panel:admin', ProtectPanelWithFirewall::class])->get('/admin/ffw-panel-scope', fn () => 'ok');

    $this->get('/admin/ffw-panel-scope', ['REMOTE_ADDR' => '203.0.113.77'])->assertForbidden();
});

it('falls back to the global resolver when the panel has no scopeUsing()', function (): void {
    FirewallRule::query()->create(['scope' => 'site:9', 'ip' => '203.0.113.78', 'action' => RuleAction::Deny]);
    FilamentFirewall::resolveScopeUsing(static fn (Request $request): ?string => 'site:9');

    Route::middleware(['panel:admin', ProtectPanelWithFirewall::class])->get('/admin/ffw-panel-fallback', fn () => 'ok');

    $this->get('/admin/ffw-panel-fallback', ['REMOTE_ADDR' => '203.0.113.78'])->assertForbidden();
});

it('excludes Livewire endpoints and panel requests from the default public rate limit', function (): void {
    config()->set('filament-firewall.rate_limit.enabled', true);
    config()->set('filament-firewall.rate_limit.max_attempts', 2);

    Route::middleware(ProtectWithFirewall::class)->post('/livewire-abc12345/update', fn () => 'ok');
    Route::middleware(ProtectWithFirewall::class)->get('/public-page', fn () => 'ok');
    Route::middleware(['panel:admin', ProtectPanelWithFirewall::class])->get('/admin/ffw-poll', fn () => 'ok');

    foreach (range(1, 5) as $_) {
        $this->post('/livewire-abc12345/update', [], ['REMOTE_ADDR' => '198.51.100.40'])->assertOk();
        $this->get('/admin/ffw-poll', ['REMOTE_ADDR' => '198.51.100.40'])->assertOk();
    }

    $this->get('/public-page', ['REMOTE_ADDR' => '198.51.100.40'])->assertOk();
    $this->get('/public-page', ['REMOTE_ADDR' => '198.51.100.40'])->assertOk();
    $this->get('/public-page', ['REMOTE_ADDR' => '198.51.100.40'])->assertStatus(429);
});
