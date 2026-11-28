<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Services;

use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Cache;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Models\FirewallRule;

/**
 * Cache-first repository of active firewall allow/deny CIDR rules.
 * Keeps hot-path evaluations at 0 DB queries while invalidating immediately on any rule change.
 */
final class RuleRepository
{
    private const string VERSION_KEY = 'rules_version';

    public function __construct(
        private readonly AutoBanService $autoBan,
    ) {}

    /**
     * Return compiled active allow & deny CIDR lists for global (`scope = null`) plus optional `$scope`.
     *
     * @return array{allow: list<string>, deny: list<string>}
     */
    public function activeCidrs(?string $scope = null): array
    {
        $cleanScope = $this->normalizeScope($scope);
        $version = $this->version();
        $cacheKey = $this->prefix().':rules:v'.$version.':'.($cleanScope ?? 'global');
        $ttl = $this->ttlSeconds();

        $cached = $this->store()->get($cacheKey);

        if (is_array($cached)) {
            return $this->filterUnexpired($cached);
        }

        $entries = $this->loadFromDatabase($cleanScope);
        $this->store()->put($cacheKey, $entries, $ttl);

        return $this->filterUnexpired($entries);
    }

    public function invalidate(?string $scope = null): void
    {
        $store = $this->store();
        $key = $this->prefix().':'.self::VERSION_KEY;

        if (! $store->has($key)) {
            $store->forever($key, 2);

            return;
        }

        $next = $store->increment($key);

        if ($next === false) {
            $current = $store->get($key, 1);
            $store->forever($key, (is_numeric($current) ? (int) $current : 1) + 1);
        }
    }

    /**
     * @return list<array{cidr: string, action: string, expires_at: int|null}>
     */
    private function loadFromDatabase(?string $scope): array
    {
        try {
            $query = FirewallRule::query()
                ->active()
                ->where(static function ($q) use ($scope): void {
                    $q->whereNull('scope');

                    if ($scope !== null) {
                        $q->orWhere('scope', $scope);
                    }
                });

            $rows = $query->get(['scope', 'ip', 'prefix_size', 'action', 'source', 'expires_at']);
        } catch (QueryException) {
            // Fail-open before migrations have run.
            return [];
        }

        // Temporary bans are enforced via per-IP cache keys (O(1)), never via the compiled list. If the cache was
        // flushed or evicted (marker missing), re-hydrate those keys from the DB rows, which remain the source of truth.
        $hydratedKey = $this->prefix().':bans_hydrated:'.($scope ?? 'global');
        $hydrate = ! $this->store()->has($hydratedKey);
        $entries = [];

        foreach ($rows as $row) {
            if ($row->isCacheBan()) {
                if ($hydrate) {
                    $this->autoBan->hydrate($row->ip, $row->prefix_size, $row->scope, $row->expires_at?->getTimestamp());
                }

                continue;
            }

            try {
                $cidr = $row->cidr();
            } catch (\InvalidArgumentException) {
                continue;
            }

            if ($cidr === '') {
                continue;
            }

            $entries[] = [
                'cidr' => $cidr,
                'action' => $row->action->value,
                'expires_at' => $row->expires_at?->getTimestamp(),
            ];
        }

        if ($hydrate) {
            $this->store()->forever($hydratedKey, true);
        }

        return $entries;
    }

    /**
     * @param  array<array-key, mixed>  $entries
     * @return array{allow: list<string>, deny: list<string>}
     */
    private function filterUnexpired(array $entries): array
    {
        $now = time();
        $allow = [];
        $deny = [];

        foreach ($entries as $entry) {
            if (! is_array($entry)) {
                continue;
            }

            $cidr = $entry['cidr'] ?? null;
            $action = $entry['action'] ?? null;
            $expiresAt = $entry['expires_at'] ?? null;

            if (! is_string($cidr) || $cidr === '' || ! is_string($action)) {
                continue;
            }

            if (is_int($expiresAt) && $expiresAt <= $now) {
                continue;
            }

            if ($action === RuleAction::Allow->value) {
                $allow[] = $cidr;
            } elseif ($action === RuleAction::Deny->value) {
                $deny[] = $cidr;
            }
        }

        return [
            'allow' => array_values(array_unique($allow)),
            'deny' => array_values(array_unique($deny)),
        ];
    }

    private function version(): int
    {
        $raw = $this->store()->get($this->prefix().':'.self::VERSION_KEY, 1);

        return is_int($raw) ? max(1, $raw) : (is_numeric($raw) ? max(1, (int) $raw) : 1);
    }

    private function ttlSeconds(): int
    {
        $raw = config('filament-firewall.cache.rules_ttl_seconds', 300);

        return max(1, is_int($raw) ? $raw : (is_numeric($raw) ? (int) $raw : 300));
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

    private function store(): CacheRepository
    {
        $storeName = config('filament-firewall.cache.store');

        return is_string($storeName) && trim($storeName) !== ''
            ? Cache::store(trim($storeName))
            : Cache::store();
    }
}
