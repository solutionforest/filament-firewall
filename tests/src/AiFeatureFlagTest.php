<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Route;
use Laravel\Pennant\Feature;
use SolutionForest\FilamentFirewall\Ai\AiManager;
use SolutionForest\FilamentFirewall\Facades\FilamentFirewall;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallAiReviewResource;
use SolutionForest\FilamentFirewall\Middleware\ProtectWithFirewall;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Support\AppealLink;
use SolutionForest\FilamentFirewall\Tests\Fixtures\TestUser;

beforeEach(function (): void {
    Cache::flush();
    config()->set('filament-firewall.ai.enabled', true);
    config()->set('filament-firewall.ai.feature', 'filament-firewall-ai');
    Feature::define('filament-firewall-ai', fn (): bool => false);
});

it('keeps AI off while the Pennant feature is inactive and turns it on when activated', function (): void {
    $ai = app(AiManager::class);

    expect($ai->enabled())->toBeFalse()
        ->and(AppealLink::enabled())->toBeFalse();

    Feature::for(null)->activate('filament-firewall-ai');
    $ai->forgetFeatureCache();

    expect($ai->enabled())->toBeTrue()
        ->and(AppealLink::enabled())->toBeTrue();

    Feature::for(null)->deactivate('filament-firewall-ai');
    $ai->forgetFeatureCache();

    expect($ai->enabled())->toBeFalse();
});

it('caches the Pennant result for feature_cache_seconds', function (): void {
    $ai = app(AiManager::class);
    expect($ai->enabled())->toBeFalse();

    Feature::for(null)->activate('filament-firewall-ai');

    // Still the cached value until the cache expires or is forgotten.
    expect($ai->enabled())->toBeFalse();

    config()->set('filament-firewall.ai.feature_cache_seconds', 0);

    expect($ai->enabled())->toBeTrue();
});

it('uses the global scope, so the flag ignores the signed-in user', function (): void {
    Feature::for(null)->activate('filament-firewall-ai');
    $this->actingAs(TestUser::query()->create([
        'name' => 'Admin', 'email' => 'flag@example.test', 'password' => bcrypt('secret'),
    ]));

    expect(app(AiManager::class)->enabled())->toBeTrue();
});

it('lets ai.enabled=false override an active feature', function (): void {
    Feature::for(null)->activate('filament-firewall-ai');
    config()->set('filament-firewall.ai.enabled', false);

    expect(app(AiManager::class)->enabled())->toBeFalse()
        ->and(FirewallAiReviewResource::canAccess())->toBeFalse();
});

it('drops the appeal link from block responses while the feature is off', function (): void {
    FilamentFirewall::ban('203.0.113.50', 60, 'test', FirewallRule::SOURCE_AUTO_BAN);
    Route::middleware(ProtectWithFirewall::class)->get('/page', fn () => 'ok');

    $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.50'])->get('/page')
        ->assertForbidden()
        ->assertDontSee('firewall/appeal');
});
