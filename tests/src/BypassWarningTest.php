<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use SolutionForest\FilamentFirewall\Middleware\ProtectWithFirewall;

beforeEach(function (): void {
    Cache::flush();
    config()->set('filament-firewall.bypass.ips', ['127.0.0.1', '::1']);
    config()->set('filament-firewall.trusted_proxies', []);
    config()->set('filament-firewall.rate_limit.enabled', false);
    Route::middleware(ProtectWithFirewall::class)->get('/ffw-bypass', fn () => 'ok');
});

it('warns once (cache-throttled) when localhost bypass sees X-Forwarded-For from an untrusted peer', function (): void {
    Log::spy();

    $this->get('/ffw-bypass', ['REMOTE_ADDR' => '127.0.0.1', 'X-Forwarded-For' => '198.51.100.1'])->assertOk();
    $this->get('/ffw-bypass', ['REMOTE_ADDR' => '127.0.0.1', 'X-Forwarded-For' => '198.51.100.2'])->assertOk();

    Log::shouldHaveReceived('warning')
        ->once()
        ->withArgs(static fn (string $message): bool => str_contains($message, 'trusted_proxies'));
});

it('does not warn for plain localhost requests or when the warning is disabled', function (): void {
    Log::spy();

    $this->get('/ffw-bypass', ['REMOTE_ADDR' => '127.0.0.1'])->assertOk();

    config()->set('filament-firewall.bypass.warn_on_forwarded_localhost', false);
    $this->get('/ffw-bypass', ['REMOTE_ADDR' => '127.0.0.1', 'X-Forwarded-For' => '198.51.100.1'])->assertOk();

    Log::shouldNotHaveReceived('warning');
});

it('does not warn when the localhost peer is a configured trusted proxy', function (): void {
    Log::spy();
    config()->set('filament-firewall.trusted_proxies', ['127.0.0.1']);

    $this->get('/ffw-bypass', ['REMOTE_ADDR' => '127.0.0.1', 'X-Forwarded-For' => '127.0.0.1'])->assertOk();

    Log::shouldNotHaveReceived('warning');
});
