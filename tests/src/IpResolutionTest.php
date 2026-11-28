<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use SolutionForest\FilamentFirewall\Support\IpAddress;
use Symfony\Component\HttpFoundation\Request as SymfonyRequest;

afterEach(function (): void {
    SymfonyRequest::setTrustedProxies([], -1);
});

/**
 * @return array{0: string, 1: string}
 */
function resolveBothWays(string $remote, string $forwardedFor, array $trusted): array
{
    config()->set('filament-firewall.trusted_proxies', $trusted);

    $request = Request::create('/x', 'GET', server: [
        'REMOTE_ADDR' => $remote,
        'HTTP_X_FORWARDED_FOR' => $forwardedFor,
    ]);

    $ours = IpAddress::fromRequest($request);

    SymfonyRequest::setTrustedProxies($trusted, SymfonyRequest::HEADER_X_FORWARDED_FOR);
    $laravel = IpAddress::normalize((string) $request->ip());
    SymfonyRequest::setTrustedProxies([], -1);

    return [$ours, $laravel];
}

it('strips ports from X-Forwarded-For entries instead of walking left to attacker-controlled hops', function (): void {
    [$ours, $laravel] = resolveBothWays('10.0.0.5', '6.6.6.6, 2.2.2.2:5555', ['10.0.0.0/8']);

    expect($ours)->toBe('2.2.2.2')->and($ours)->toBe($laravel);
});

it('strips brackets and ports from IPv6 X-Forwarded-For entries', function (): void {
    [$ours, $laravel] = resolveBothWays('10.0.0.5', '6.6.6.6, [2001:db8::1]:443', ['10.0.0.0/8']);

    expect($ours)->toBe('2001:db8::1')->and($ours)->toBe($laravel);
});

it('matches Laravel request ip() for mixed chains with trusted hops, ports, and garbage', function (string $forwardedFor): void {
    [$ours, $laravel] = resolveBothWays('10.0.0.5', $forwardedFor, ['10.0.0.0/8']);

    expect($ours)->toBe($laravel);
})->with([
    '1.2.3.4, 198.51.100.77, 10.0.0.2',
    '1.2.3.4, 198.51.100.77:8080, 10.0.0.2:443',
    'garbage, 198.51.100.77',
    '10.0.0.1, 10.0.0.2',
    '10.0.0.9:1234',
    '[2001:db8::5], 10.0.0.3',
    '::ffff:203.0.113.5',
]);

it('ignores the spoofable left-most X-Forwarded-For entry when the app trusts every proxy (Laravel Cloud / TrustProxies "*")', function (): void {
    // Laravel 13 TrustProxies::at('*') registers 0.0.0.0/0 and ::/0.
    SymfonyRequest::setTrustedProxies(['0.0.0.0/0', '::/0'], SymfonyRequest::HEADER_X_FORWARDED_FOR);
    // Cloudflare edge + the platform load balancer are the firewall's trusted proxies.
    config()->set('filament-firewall.trusted_proxies', ['10.0.0.0/8', '172.64.0.0/13']);

    $request = Request::create('/x', 'GET', server: [
        'REMOTE_ADDR' => '10.1.2.3',
        // Client-forged prefix, real client, then the Cloudflare edge.
        'HTTP_X_FORWARDED_FOR' => '127.0.0.1, 198.51.100.9, 203.0.113.77, 172.68.1.1',
    ]);

    expect($request->ip())->toBe('127.0.0.1') // what Laravel says: attacker-controlled
        ->and(IpAddress::fromRequest($request))->toBe('203.0.113.77');
});

it('resolves to REMOTE_ADDR, not the forged header, when the app trusts every proxy and no firewall proxies are set', function (): void {
    SymfonyRequest::setTrustedProxies(['0.0.0.0/0', '::/0'], SymfonyRequest::HEADER_X_FORWARDED_FOR);
    config()->set('filament-firewall.trusted_proxies', []);

    $request = Request::create('/x', 'GET', server: [
        'REMOTE_ADDR' => '198.51.100.20',
        'HTTP_X_FORWARDED_FOR' => '127.0.0.1',
    ]);

    expect(IpAddress::fromRequest($request))->toBe('198.51.100.20');
});
