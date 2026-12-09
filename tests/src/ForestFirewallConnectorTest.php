<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Queue;
use SolutionForest\FilamentFirewall\Connector\ForestFirewallConnector;
use SolutionForest\FilamentFirewall\Events\FirewallBlocked;
use SolutionForest\FilamentFirewall\Jobs\PushForestFirewallEvent;
use SolutionForest\FilamentFirewall\Models\FirewallRule;

beforeEach(function (): void {
    config()->set('filament-firewall.connector.enabled', true);
    config()->set('filament-firewall.connector.url', 'https://firewall.test');
    config()->set('filament-firewall.connector.token', 'ffg_test');
    config()->set('filament-firewall.connector.queue', false);
    config()->set('filament-firewall.connector.verify_signature', true);
    config()->set('filament-firewall.connector.verify_tls', true);
    config()->set('filament-firewall.connector.scope', null);
});

/**
 * @param  list<array<string, mixed>>  $rules
 * @return array{payload_json: string, signature: string}
 */
function signedRuleBundle(array $rules): array
{
    $keypair = sodium_crypto_sign_keypair();
    $publicKey = sodium_crypto_sign_publickey($keypair);
    $secretKey = sodium_crypto_sign_secretkey($keypair);
    $payload = json_encode([
        'server_id' => 1,
        'revision' => 7,
        'generated_at_unix' => time(),
        'docker_support' => false,
        'rules' => $rules,
    ], JSON_THROW_ON_ERROR);
    $signature = sodium_crypto_sign_detached($payload, $secretKey);

    config()->set('filament-firewall.connector.public_key', base64_encode($publicKey));

    return ['payload_json' => $payload, 'signature' => base64_encode($signature)];
}

it('pushes blocked requests to the control plane when enabled', function (): void {
    Http::fake([
        'firewall.test/api/v1/guardian/events' => Http::response(['ingested' => 1], 202),
    ]);

    app(ForestFirewallConnector::class)->pushBlockedRequest(
        new FirewallBlocked('203.0.113.9', 'probe', 'GET', '/.env', 404, 'site-a'),
    );

    Http::assertSent(function (Request $request): bool {
        $event = $request->data()['events'][0] ?? [];

        return $request->url() === 'https://firewall.test/api/v1/guardian/events'
            && $request->hasHeader('Authorization', 'Bearer ffg_test')
            && ($event['ip'] ?? null) === '203.0.113.9'
            && ($event['reason'] ?? null) === 'probe'
            && ($event['category'] ?? null) === 'firewall'
            && ($event['evidence']['scope'] ?? null) === 'site-a';
    });
});

it('queues event pushes when the connector queue option is on', function (): void {
    Queue::fake();
    config()->set('filament-firewall.connector.queue', true);

    app(ForestFirewallConnector::class)->pushBlockedRequest(
        new FirewallBlocked('203.0.113.10', 'rate_limit', 'GET', '/', 429),
    );

    Queue::assertPushed(PushForestFirewallEvent::class);
});

it('forwards FirewallBlocked events through the registered listener', function (): void {
    Queue::fake();
    config()->set('filament-firewall.connector.queue', true);

    event(new FirewallBlocked('203.0.113.11', 'auto_ban', 'GET', '/admin', 403));

    Queue::assertPushed(PushForestFirewallEvent::class);
});

it('verifies and applies signed fleet rules', function (): void {
    $bundle = signedRuleBundle([
        [
            'id' => 1,
            'cidr' => '203.0.113.0/24',
            'action' => 'deny',
            'mode' => 'block',
            'source' => 'fleet_sync',
            'reason' => 'Scanner subnet',
            'expires_at_unix' => null,
        ],
        [
            'id' => 2,
            'cidr' => '198.51.100.7/32',
            'action' => 'deny',
            'mode' => 'watch',
            'source' => 'fleet_sync',
            'reason' => 'Watch only',
            'expires_at_unix' => null,
        ],
    ]);

    Http::fake([
        'firewall.test/api/v1/guardian/rules' => Http::response($bundle, 200),
    ]);

    $applied = app(ForestFirewallConnector::class)->pullRules();

    expect($applied)->toBe(1);

    $rule = FirewallRule::query()
        ->where('source', FirewallRule::SOURCE_FOREST_FIREWALL)
        ->first();

    expect($rule)->not->toBeNull()
        ->and($rule->ip)->toBe('203.0.113.0')
        ->and($rule->prefix_size)->toBe(24)
        ->and(FirewallRule::query()->where('source', FirewallRule::SOURCE_FOREST_FIREWALL)->count())->toBe(1);
});

it('rejects a tampered rule bundle', function (): void {
    $bundle = signedRuleBundle([
        [
            'id' => 1,
            'cidr' => '203.0.113.0/24',
            'action' => 'deny',
            'mode' => 'block',
            'source' => 'fleet_sync',
            'reason' => 'Scanner subnet',
            'expires_at_unix' => null,
        ],
    ]);
    $bundle['payload_json'] = str_replace('203.0.113.0', '203.0.113.99', $bundle['payload_json']);

    Http::fake([
        'firewall.test/api/v1/guardian/rules' => Http::response($bundle, 200),
    ]);

    expect(fn () => app(ForestFirewallConnector::class)->pullRules())
        ->toThrow(RuntimeException::class, 'signature verification failed');
});

it('stays inert when the connector is disabled', function (): void {
    config()->set('filament-firewall.connector.enabled', false);
    Http::fake();

    app(ForestFirewallConnector::class)->pushBlockedRequest(
        new FirewallBlocked('203.0.113.12', 'probe', 'GET', '/.env', 404),
    );

    Http::assertNothingSent();
});

it('de-duplicates repeated pushes for the same IP and reason', function (): void {
    Http::fake([
        'firewall.test/api/v1/guardian/events' => Http::response(['ingested' => 1], 202),
    ]);

    $connector = app(ForestFirewallConnector::class);

    foreach (range(1, 5) as $_) {
        $connector->pushBlockedRequest(new FirewallBlocked('203.0.113.20', 'denylist', 'GET', '/', 403));
    }

    $connector->pushBlockedRequest(new FirewallBlocked('203.0.113.20', 'rate_limit', 'GET', '/', 429));

    Http::assertSentCount(2);
});

it('never throws on the request path when the control plane is down', function (): void {
    Http::fake([
        'firewall.test/api/v1/guardian/events' => Http::response('down', 503),
    ]);

    app(ForestFirewallConnector::class)->pushBlockedRequest(
        new FirewallBlocked('203.0.113.21', 'probe', 'GET', '/.env', 404),
    );

    Http::assertSentCount(1);
});
