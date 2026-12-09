<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Connector;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use InvalidArgumentException;
use RuntimeException;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Events\FirewallBlocked;
use SolutionForest\FilamentFirewall\Jobs\PushForestFirewallEvent;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Support\IpAddress;

/**
 * Optional opt-in bridge to a ForestFirewall Control Plane.
 *
 * It is deliberately one-way for traffic signals (app-layer blocked events and loginguard lockouts go up)
 * and one-way for policy (Ed25519-signed fleet rules come down). Nothing is sent unless `enabled`, `url`
 * and `token` are all configured, and every remote failure is swallowed so a Control Plane outage can
 * never break the host application.
 */
final class ForestFirewallConnector
{
    public function enabled(): bool
    {
        return $this->flag('filament-firewall.connector.enabled', false)
            && $this->text('filament-firewall.connector.url') !== ''
            && $this->text('filament-firewall.connector.token') !== '';
    }

    public function pushBlockedRequest(FirewallBlocked $event): void
    {
        if (! $this->enabled()) {
            return;
        }

        $this->dispatchEvent([
            'category' => 'firewall',
            'severity' => 'medium',
            'ip' => IpAddress::normalize($event->ip),
            'reason' => $event->reason,
            'method' => $event->method,
            'path' => mb_substr($event->path, 0, 2000),
            'user_agent' => null,
            'status_code' => $event->statusCode,
            'action_taken' => 'blocked',
            'evidence' => array_filter([
                'scope' => $event->scope,
                'source' => 'filament-firewall',
            ], static fn (mixed $value): bool => $value !== null),
            'occurred_at_unix' => now()->getTimestamp(),
        ]);
    }

    public function pushLoginLockout(string $ip, ?string $scope = null): void
    {
        if (! $this->enabled()) {
            return;
        }

        $this->dispatchEvent([
            'category' => 'firewall',
            'severity' => 'high',
            'ip' => IpAddress::normalize($ip),
            'reason' => 'login_lockout',
            'method' => 'POST',
            'path' => '/login',
            'user_agent' => null,
            'status_code' => 429,
            'action_taken' => 'blocked',
            'evidence' => array_filter([
                'scope' => $scope,
                'source' => 'filament-loginguard',
            ], static fn (mixed $value): bool => $value !== null),
            'occurred_at_unix' => now()->getTimestamp(),
        ]);
    }

    /**
     * Sends one event payload immediately (used by the queued job and by tests).
     *
     * @param  array<mixed, mixed>  $event
     */
    public function deliverEvent(array $event): void
    {
        if (! $this->enabled()) {
            return;
        }

        $this->client()
            ->post('/api/v1/guardian/events', ['events' => [$event]])
            ->throw();
    }

    /**
     * Pulls the signed fleet bundle, verifies it, and applies deny/block rules locally.
     *
     * @return int Number of rules applied.
     */
    public function pullRules(): int
    {
        if (! $this->enabled()) {
            return 0;
        }

        $response = $this->client()->get('/api/v1/guardian/rules');
        $response->throw();

        $data = $response->json();

        if (! is_array($data)) {
            throw new RuntimeException('ForestFirewall returned an invalid rule bundle envelope.');
        }

        return $this->applyBundle($this->verifyAndDecode($data));
    }

    /**
     * @param  array<mixed, mixed>  $data
     * @return array<mixed, mixed>
     */
    private function verifyAndDecode(array $data): array
    {
        $payload = $data['payload_json'] ?? null;
        $signature = $data['signature'] ?? null;

        if (! is_string($payload) || ! is_string($signature)) {
            throw new RuntimeException('ForestFirewall rule bundle is missing payload_json or signature.');
        }

        if ($this->flag('filament-firewall.connector.verify_signature', true)) {
            $publicKey = base64_decode($this->text('filament-firewall.connector.public_key'), true);
            $rawSignature = base64_decode($signature, true);

            if ($this->text('filament-firewall.connector.public_key') === '') {
                throw new RuntimeException('ForestFirewall connector needs the Control Plane public key to verify rules.');
            }

            if ($publicKey === false || $publicKey === '' || $rawSignature === false || $rawSignature === '') {
                throw new RuntimeException('ForestFirewall rule signature or public key is not valid base64.');
            }

            if (! function_exists('sodium_crypto_sign_verify_detached')) {
                throw new RuntimeException('The sodium extension is required to verify ForestFirewall rules.');
            }

            if (! sodium_crypto_sign_verify_detached($rawSignature, $payload, $publicKey)) {
                throw new RuntimeException('ForestFirewall rule bundle signature verification failed.');
            }
        }

        $bundle = json_decode($payload, true);

        if (! is_array($bundle)) {
            throw new RuntimeException('ForestFirewall rule bundle payload is not valid JSON.');
        }

        return $bundle;
    }

    /**
     * @param  array<mixed, mixed>  $bundle
     */
    private function applyBundle(array $bundle): int
    {
        $rules = $bundle['rules'] ?? null;

        if (! is_array($rules)) {
            return 0;
        }

        $scope = $this->text('filament-firewall.connector.scope');
        $scope = $scope !== '' ? $scope : null;

        /** @var array<string, true> $seen */
        $seen = [];
        $applied = 0;

        foreach ($rules as $rule) {
            if (! is_array($rule)) {
                continue;
            }

            if (($rule['action'] ?? null) !== 'deny' || ($rule['mode'] ?? null) !== 'block') {
                continue;
            }

            $cidr = $rule['cidr'] ?? null;

            if (! is_string($cidr)) {
                continue;
            }

            $parts = explode('/', $cidr, 2);
            $ip = IpAddress::normalize($parts[0]);
            $prefix = isset($parts[1]) && is_numeric($parts[1]) ? (int) $parts[1] : null;

            if ($ip === '') {
                continue;
            }

            try {
                $seen[IpAddress::formatCidr($ip, $prefix)] = true;
            } catch (InvalidArgumentException) {
                continue;
            }

            $reason = isset($rule['reason']) && is_string($rule['reason']) && $rule['reason'] !== ''
                ? mb_substr($rule['reason'], 0, 255)
                : 'ForestFirewall fleet rule';

            $expiresAt = isset($rule['expires_at_unix']) && is_numeric($rule['expires_at_unix'])
                ? now()->setTimestamp((int) $rule['expires_at_unix'])
                : null;

            FirewallRule::query()->updateOrCreate(
                [
                    'scope' => $scope,
                    'ip' => $ip,
                    'prefix_size' => $prefix,
                    'source' => FirewallRule::SOURCE_FOREST_FIREWALL,
                ],
                [
                    'action' => RuleAction::Deny,
                    'reason' => $reason,
                    'expires_at' => $expiresAt,
                ],
            );

            $applied++;
        }

        $this->pruneStale($seen, $scope);

        return $applied;
    }

    /**
     * @param  array<string, true>  $seen
     */
    private function pruneStale(array $seen, ?string $scope): void
    {
        FirewallRule::query()
            ->where('source', FirewallRule::SOURCE_FOREST_FIREWALL)
            ->when(
                $scope === null,
                static fn (Builder $query): Builder => $query->whereNull('scope'),
                static fn (Builder $query): Builder => $query->where('scope', $scope),
            )
            ->get()
            ->each(function (FirewallRule $rule) use ($seen): void {
                $key = IpAddress::formatCidr($rule->ip, $rule->prefix_size);

                if (! isset($seen[$key])) {
                    $rule->delete();
                }
            });
    }

    /**
     * @param  array<mixed, mixed>  $event
     */
    private function dispatchEvent(array $event): void
    {
        try {
            if (! $this->shouldPush($event)) {
                return;
            }

            if ($this->flag('filament-firewall.connector.queue', true)) {
                dispatch(new PushForestFirewallEvent($event));

                return;
            }

            $this->deliverEvent($event);
        } catch (\Throwable) {
            // A Control Plane, queue or cache outage must never affect traffic on the request path.
        }
    }

    /**
     * De-duplicates pushes per IP + reason so a flood of blocked requests from one attacker (including
     * IPs banned by pulled fleet rules) produces one upstream event per window, not one per request.
     *
     * @param  array<mixed, mixed>  $event
     */
    private function shouldPush(array $event): bool
    {
        $raw = config('filament-firewall.connector.push_throttle_seconds', 60);
        $seconds = is_numeric($raw) ? (int) $raw : 60;

        if ($seconds <= 0) {
            return true;
        }

        $ip = is_string($event['ip'] ?? null) ? $event['ip'] : '';
        $reason = is_string($event['reason'] ?? null) ? $event['reason'] : '';

        return Cache::add('filament-firewall:forest-push:'.sha1($ip.'|'.$reason), true, $seconds);
    }

    private function client(): PendingRequest
    {
        $timeout = config('filament-firewall.connector.timeout', 10);
        $request = Http::baseUrl($this->text('filament-firewall.connector.url'))
            ->withToken($this->text('filament-firewall.connector.token'))
            ->acceptJson()
            ->timeout(is_numeric($timeout) ? (int) $timeout : 10);

        if (! $this->flag('filament-firewall.connector.verify_tls', true)) {
            $request = $request->withoutVerifying();
        }

        return $request;
    }

    private function text(string $key): string
    {
        $value = config($key);

        return is_string($value) ? trim($value) : '';
    }

    private function flag(string $key, bool $default): bool
    {
        $value = config($key, $default);

        return is_bool($value) ? $value : (bool) $value;
    }
}
