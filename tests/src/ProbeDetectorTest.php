<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Route;
use SolutionForest\FilamentFirewall\Facades\FilamentFirewall;
use SolutionForest\FilamentFirewall\Middleware\ProtectWithFirewall;
use SolutionForest\FilamentFirewall\Services\ProbeDetector;

beforeEach(function (): void {
    Cache::flush();
});

it('does not treat ../ in the query string as a traversal probe', function (string $uri): void {
    expect(app(ProbeDetector::class)->isProbe(Request::create($uri)))->toBeFalse();
})->with([
    '/search?q=../docs',
    '/search?q=..%2Fdocs',
    '/login?redirect=..%5Cadmin',
]);

it('still detects traversal and NUL bytes in the decoded path', function (string $uri): void {
    expect(app(ProbeDetector::class)->isProbe(Request::create($uri)))->toBeTrue();
})->with([
    '/static/..%2f..%2fetc/passwd',
    '/files/..%5cwindows/win.ini',
    '/download/file%00.php',
]);

it('never records an auto-ban strike for a query-string ../ through the middleware', function (): void {
    config()->set('filament-firewall.rate_limit.enabled', false);
    config()->set('filament-firewall.auto_ban.threshold', 1);

    Route::middleware(ProtectWithFirewall::class)
        ->get('/search', fn () => 'ok');

    $this->get('/search?q=../docs', ['REMOTE_ADDR' => '198.51.100.31'])->assertOk();
    $this->get('/search', ['REMOTE_ADDR' => '198.51.100.31'])->assertOk();

    expect(FilamentFirewall::withinBlocklist('198.51.100.31'))->toBeFalse();
});
