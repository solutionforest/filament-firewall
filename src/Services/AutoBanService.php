<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Services;

use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Cache;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Support\IpAddress;

/**
 * Cache-backed fail2ban-style auto-banning service (Octane-safe, O(1) cache lookup).
 */
final class AutoBanService
{
    public function __construct(
        private readonly RuleRepository $rules,
    ) {}

    public function isBanned(string $ip, ?string $scope = null): bool
    {
        $canonical = IpAddress::normalize($ip);

        if ($canonical === '') {
            return false;
        }

        if ($this->store()->has($this->banKey($canonical, null))) {
            return true;
        }

        $cleanScope = $this->normalizeScope($scope);

        return $cleanScope !== null && $this->store()->has($this->banKey($canonical, $cleanScope));
    }

    /**
     * Record a strike for an IP and auto-ban if the configured threshold is reached.
     *
     * @return bool True if this strike triggered a new ban.
     */
    public function recordStrike(string $ip, string $reason, ?string $scope = null): bool
    {
        if (! (bool) config('filament-firewall.auto_ban.enabled', true)) {
            return false;
        }

        $canonical = IpAddress::normalize($ip);

        if ($canonical === '') {
            return false;
        }

        $cleanScope = $this->normalizeScope($scope);
        $threshold = max(1, $this->configInt('filament-firewall.auto_ban.threshold', 5));
        $windowMinutes = max(1, $this->configInt('filament-firewall.auto_ban.window_minutes', 10));
        $durationMinutes = max(1, $this->configInt('filament-firewall.auto_ban.duration_minutes', 60));

        $strikeKey = $this->strikeKey($canonical, $cleanScope);
        $store = $this->store();

        $current = $store->get($strikeKey, 0);
        $count = (is_numeric($current) ? (int) $current : 0) + 1;
        $store->put($strikeKey, $count, $windowMinutes * 60);

        if ($count < $threshold) {
            return false;
        }

        $store->forget($strikeKey);
        $this->ban(
            ip: $canonical,
            minutes: $durationMinutes,
            reason: sprintf('Auto-ban after %d %s strikes', $count, $reason),
            source: FirewallRule::SOURCE_AUTO_BAN,
            scope: $cleanScope,
        );

        return true;
    }

    public function ban(
        string $ip,
        int $minutes,
        string $reason = 'Auto-banned',
        string $source = FirewallRule::SOURCE_AUTO_BAN,
        ?string $scope = null,
    ): void {
        $canonical = IpAddress::normalize($ip);

        if ($canonical === '') {
            return;
        }

        $cleanScope = $this->normalizeScope($scope);
        $ttlSeconds = max(60, $minutes * 60);

        $this->store()->put($this->banKey($canonical, $cleanScope), true, $ttlSeconds);

        if ((bool) config('filament-firewall.auto_ban.persist_rule', true)) {
            $this->persistExpiringRule($canonical, $minutes, $reason, $source, $cleanScope);
        }
    }

    public function unban(string $ip, ?string $scope = null): int
    {
        $canonical = IpAddress::normalize($ip);

        if ($canonical === '') {
            return 0;
        }

        $cleanScope = $this->normalizeScope($scope);

        $this->store()->forget($this->banKey($canonical, null));
        $this->store()->forget($this->strikeKey($canonical, null));

        if ($cleanScope !== null) {
            $this->store()->forget($this->banKey($canonical, $cleanScope));
            $this->store()->forget($this->strikeKey($canonical, $cleanScope));
        }

        try {
            $query = FirewallRule::query()
                ->where('ip', $canonical)
                ->where('action', RuleAction::Deny->value)
                ->whereNull('prefix_size');

            if ($cleanScope !== null) {
                $query->where('scope', $cleanScope);
            }

            $rawDeleted = $query->delete();
            $deleted = is_int($rawDeleted) ? $rawDeleted : 0;
        } catch (QueryException) {
            $deleted = 0;
        }

        $this->rules->invalidate($cleanScope);

        return $deleted;
    }

    private function persistExpiringRule(string $ip, int $minutes, string $reason, string $source, ?string $scope): void
    {
        try {
            $expiresAt = now()->addMinutes(max(1, $minutes));

            $existing = FirewallRule::query()
                ->where('ip', $ip)
                ->whereNull('prefix_size')
                ->where('action', RuleAction::Deny->value)
                ->where('source', $source)
                ->where('scope', $scope)
                ->first();

            if ($existing instanceof FirewallRule) {
                $existing->forceFill([
                    'reason' => mb_substr($reason, 0, 255),
                    'expires_at' => $expiresAt,
                ])->save();

                return;
            }

            FirewallRule::query()->create([
                'scope' => $scope,
                'ip' => $ip,
                'prefix_size' => null,
                'action' => RuleAction::Deny,
                'source' => $source,
                'reason' => mb_substr($reason, 0, 255),
                'expires_at' => $expiresAt,
            ]);
        } catch (QueryException) {
            // Cache ban is already active; never fail the request if migrations have not run.
        }
    }

    private function banKey(string $ip, ?string $scope): string
    {
        return $this->prefix().':ban:'.($scope ?? 'global').':'.sha1($ip);
    }

    private function strikeKey(string $ip, ?string $scope): string
    {
        return $this->prefix().':strikes:'.($scope ?? 'global').':'.sha1($ip);
    }

    private function prefix(): string
    {
        $raw = config('filament-firewall.cache.prefix', 'filament_firewall');

        return is_string($raw) && trim($raw) !== '' ? trim($raw) : 'filament_firewall';
    }

    private function normalizeScope(?string $scope): ?string
    {
        return is_string($scope) && trim($scope) !== '' ? trim($scope) : null;
    }

    private function configInt(string $key, int $default): int
    {
        $raw = config($key, $default);

        return is_int($raw) ? $raw : (is_numeric($raw) ? (int) $raw : $default);
    }

    private function store(): CacheRepository
    {
        $storeName = config('filament-firewall.cache.store');

        return is_string($storeName) && trim($storeName) !== ''
            ? Cache::store(trim($storeName))
            : Cache::store();
    }
}
