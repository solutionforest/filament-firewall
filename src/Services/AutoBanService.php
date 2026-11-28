<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Services;

use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Cache;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Support\IpAddress;

/**
 * Cache-backed fail2ban-style auto-banning service (Octane-safe, O(1) cache lookup).
 *
 * Temporary bans (sources auto_ban / loginguard / ban) are enforced from per-subject cache keys only and are
 * NOT compiled into the per-request deny list, so mass auto-bans never bloat the hot path. Their DB rows stay
 * the source of truth and are re-hydrated into the cache by RuleRepository after a cache flush/eviction.
 * IPv6 addresses are banned per /64 (configurable) so attackers cannot rotate through their allocation.
 */
final class AutoBanService
{
    public function isBanned(string $ip, ?string $scope = null): bool
    {
        $subject = $this->subject($ip);

        if ($subject === '') {
            return false;
        }

        if ($this->store()->has($this->banKey($subject, null))) {
            return true;
        }

        $cleanScope = $this->normalizeScope($scope);

        return $cleanScope !== null && $this->store()->has($this->banKey($subject, $cleanScope));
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

        $subject = $this->subject($ip);

        // A trusted proxy or load balancer is never the attacker: banning it would block every visitor.
        if ($subject === '' || IpAddress::isTrustedProxy($ip)) {
            return false;
        }

        $cleanScope = $this->normalizeScope($scope);
        $threshold = max(1, $this->configInt('filament-firewall.auto_ban.threshold', 5));
        $windowMinutes = max(1, $this->configInt('filament-firewall.auto_ban.window_minutes', 10));
        $durationMinutes = max(1, $this->configInt('filament-firewall.auto_ban.duration_minutes', 60));

        $strikeKey = $this->strikeKey($subject, $cleanScope);
        $store = $this->store();

        $current = $store->get($strikeKey, 0);
        $count = (is_numeric($current) ? (int) $current : 0) + 1;
        $store->put($strikeKey, $count, $windowMinutes * 60);

        if ($count < $threshold) {
            return false;
        }

        $store->forget($strikeKey);
        $this->ban(
            ip: $ip,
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
        $subject = $this->subject($ip);

        if ($subject === '') {
            return;
        }

        $cleanScope = $this->normalizeScope($scope);
        $ttlSeconds = max(60, $minutes * 60);

        $this->store()->put($this->banKey($subject, $cleanScope), true, $ttlSeconds);

        if ((bool) config('filament-firewall.auto_ban.persist_rule', true)) {
            [$ruleIp, $rulePrefix] = $this->ruleShape($ip);
            $this->persistExpiringRule($ruleIp, $rulePrefix, $minutes, $reason, $source, $cleanScope);
        }
    }

    /**
     * Lift a temporary ban for an IP in exactly one scope (`null` = global only).
     * Only temporary-ban rows (auto_ban / loginguard / ban) are removed; manual deny rules are never touched.
     */
    public function unban(string $ip, ?string $scope = null): int
    {
        $subject = $this->subject($ip);

        if ($subject === '') {
            return 0;
        }

        $cleanScope = $this->normalizeScope($scope);

        $this->store()->forget($this->banKey($subject, $cleanScope));
        $this->store()->forget($this->strikeKey($subject, $cleanScope));

        $canonical = IpAddress::normalize($ip);
        [$ruleIp, $rulePrefix] = $this->ruleShape($ip);

        try {
            $query = FirewallRule::query()
                ->withTrashed()
                ->where('action', RuleAction::Deny->value)
                ->whereIn('source', FirewallRule::banSources())
                ->where(static function (Builder $inner) use ($canonical, $ruleIp, $rulePrefix): void {
                    $inner->where(static function (Builder $exact) use ($canonical): void {
                        $exact->where('ip', $canonical)->whereNull('prefix_size');
                    });

                    if ($rulePrefix !== null) {
                        $inner->orWhere(static function (Builder $network) use ($ruleIp, $rulePrefix): void {
                            $network->where('ip', $ruleIp)->where('prefix_size', $rulePrefix);
                        });
                    }
                });

            if ($cleanScope === null) {
                $query->whereNull('scope');
            } else {
                $query->where('scope', $cleanScope);
            }

            $rawDeleted = $query->forceDelete();
            $deleted = is_int($rawDeleted) ? $rawDeleted : 0;
        } catch (QueryException) {
            $deleted = 0;
        }

        return $deleted;
    }

    /**
     * The cache subject an IP is banned under: the canonical IPv4 address, or the IPv6 network (default /64).
     */
    public function subject(string $ip): string
    {
        $canonical = IpAddress::normalize($ip);

        if ($canonical === '' || ! IpAddress::isValid($canonical)) {
            return '';
        }

        if (! IpAddress::isIpv6($canonical)) {
            return $canonical;
        }

        $prefix = $this->ipv6Prefix();

        return $prefix >= 128 ? $canonical : self::ipv6Network($canonical, $prefix).'/'.$prefix;
    }

    /**
     * Cache subject for a persisted rule row, or null when the row's shape cannot be enforced via the cache
     * (e.g. an admin edited a ban to a wider CIDR); such rows stay in the compiled deny list instead.
     */
    public function subjectForRule(string $ip, ?int $prefixSize): ?string
    {
        $canonical = IpAddress::normalize($ip);

        if ($canonical === '' || ! IpAddress::isValid($canonical)) {
            return null;
        }

        if (! IpAddress::isIpv6($canonical)) {
            return $prefixSize === null || $prefixSize === 32 ? $canonical : null;
        }

        $configured = $this->ipv6Prefix();

        if ($configured >= 128) {
            return $prefixSize === null || $prefixSize === 128 ? $canonical : null;
        }

        return $prefixSize === $configured ? self::ipv6Network($canonical, $configured).'/'.$configured : null;
    }

    /**
     * Whether a rule with these attributes is a temporary ban enforced via cache keys (not the compiled list).
     */
    public function isCacheBan(mixed $source, mixed $action, mixed $ip, mixed $prefixSize): bool
    {
        $actionValue = $action instanceof RuleAction ? $action->value : $action;

        return is_string($source)
            && in_array($source, FirewallRule::banSources(), true)
            && $actionValue === RuleAction::Deny->value
            && is_string($ip)
            && ($prefixSize === null || is_int($prefixSize))
            && $this->subjectForRule($ip, $prefixSize) !== null;
    }

    /**
     * Mirror a temporary-ban rule row into its cache key (called from FirewallRule model events),
     * so admin edits, deletions and restores take effect immediately.
     */
    public function syncRule(FirewallRule $rule, bool $deleted = false): void
    {
        $originalPrefix = $rule->getOriginal('prefix_size');
        $originalScope = $rule->getOriginal('scope');

        if ($this->isCacheBan($rule->getOriginal('source'), $rule->getOriginal('action'), $rule->getOriginal('ip'), is_numeric($originalPrefix) ? (int) $originalPrefix : null)) {
            $originalIp = $rule->getOriginal('ip');
            $originalSubject = is_string($originalIp) ? $this->subjectForRule($originalIp, is_numeric($originalPrefix) ? (int) $originalPrefix : null) : null;

            if ($originalSubject !== null) {
                $this->store()->forget($this->banKey($originalSubject, $this->normalizeScope(is_string($originalScope) ? $originalScope : null)));
            }
        }

        if (! $this->isCacheBan($rule->source, $rule->action, $rule->ip, $rule->prefix_size)) {
            return;
        }

        $subject = $this->subjectForRule($rule->ip, $rule->prefix_size);

        if ($subject === null) {
            return;
        }

        $key = $this->banKey($subject, $this->normalizeScope($rule->scope));

        if ($deleted || $rule->trashed() || $rule->isExpired()) {
            $this->store()->forget($key);

            return;
        }

        $this->putBanKey($key, $rule->expires_at?->getTimestamp());
    }

    /**
     * Re-create a ban cache key from a persisted row (used after cache flush / eviction).
     */
    public function hydrate(string $ip, ?int $prefixSize, ?string $scope, ?int $expiresAt): void
    {
        $subject = $this->subjectForRule($ip, $prefixSize);

        if ($subject === null) {
            return;
        }

        $this->putBanKey($this->banKey($subject, $this->normalizeScope($scope)), $expiresAt);
    }

    private function putBanKey(string $key, ?int $expiresAt): void
    {
        if ($expiresAt === null) {
            $this->store()->forever($key, true);

            return;
        }

        $ttl = $expiresAt - time();

        if ($ttl > 0) {
            $this->store()->put($key, true, $ttl);
        } else {
            $this->store()->forget($key);
        }
    }

    /**
     * @return array{0: string, 1: int|null} Rule row ip + prefix_size for a banned IP.
     */
    private function ruleShape(string $ip): array
    {
        $canonical = IpAddress::normalize($ip);

        if (! IpAddress::isIpv6($canonical)) {
            return [$canonical, null];
        }

        $prefix = $this->ipv6Prefix();

        return $prefix >= 128 ? [$canonical, null] : [self::ipv6Network($canonical, $prefix), $prefix];
    }

    private function persistExpiringRule(string $ip, ?int $prefixSize, int $minutes, string $reason, string $source, ?string $scope): void
    {
        try {
            $expiresAt = now()->addMinutes(max(1, $minutes));

            $existing = FirewallRule::query()
                ->where('ip', $ip)
                ->where('prefix_size', $prefixSize)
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
                'prefix_size' => $prefixSize,
                'action' => RuleAction::Deny,
                'source' => $source,
                'reason' => mb_substr($reason, 0, 255),
                'expires_at' => $expiresAt,
            ]);

            $this->enforcePersistedCap();
        } catch (QueryException) {
            // Cache ban is already active; never fail the request if migrations have not run.
        }
    }

    /**
     * Keep persisted temporary bans bounded (`auto_ban.max_persisted`): expired / trashed rows go first,
     * then the bans closest to expiry. Cache keys of evicted active bans stay valid until their TTL.
     */
    private function enforcePersistedCap(): void
    {
        $max = $this->configInt('filament-firewall.auto_ban.max_persisted', 10000);

        if ($max <= 0) {
            return;
        }

        $banRows = static fn (): Builder => FirewallRule::query()
            ->withTrashed()
            ->whereIn('source', FirewallRule::banSources());

        $excess = $banRows()->count() - $max;

        if ($excess <= 0) {
            return;
        }

        $staleIds = $banRows()
            ->where(static function (Builder $inner): void {
                $inner->whereNotNull('deleted_at')
                    ->orWhere('expires_at', '<=', now());
            })
            ->orderBy('expires_at')
            ->orderBy('id')
            ->limit($excess)
            ->pluck('id')
            ->all();

        if ($staleIds !== []) {
            $banRows()->whereKey($staleIds)->forceDelete();
            $excess -= count($staleIds);
        }

        if ($excess <= 0) {
            return;
        }

        $oldestIds = $banRows()
            ->orderBy('expires_at')
            ->orderBy('id')
            ->limit($excess)
            ->pluck('id')
            ->all();

        if ($oldestIds !== []) {
            $banRows()->whereKey($oldestIds)->forceDelete();
        }
    }

    private static function ipv6Network(string $ip, int $prefix): string
    {
        $binary = @inet_pton($ip);

        if ($binary === false || strlen($binary) !== 16) {
            return $ip;
        }

        $fullBytes = intdiv($prefix, 8);
        $remainder = $prefix % 8;
        $network = substr($binary, 0, $fullBytes);

        if ($remainder > 0) {
            $network .= chr(ord($binary[$fullBytes]) & ((0xFF << (8 - $remainder)) & 0xFF));
            $fullBytes++;
        }

        $network = str_pad($network, 16, "\0");

        return (string) inet_ntop($network);
    }

    private function ipv6Prefix(): int
    {
        return min(128, max(1, $this->configInt('filament-firewall.auto_ban.ipv6_prefix', 64)));
    }

    private function banKey(string $subject, ?string $scope): string
    {
        return $this->prefix().':ban:'.($scope ?? 'global').':'.sha1($subject);
    }

    private function strikeKey(string $subject, ?string $scope): string
    {
        return $this->prefix().':strikes:'.($scope ?? 'global').':'.sha1($subject);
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
