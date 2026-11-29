<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Ai;

use Closure;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Support\Facades\Cache;
use Laravel\Pennant\Feature;
use SolutionForest\FilamentFirewall\Ai\Contracts\AiDriver;
use SolutionForest\FilamentFirewall\Ai\Drivers\CliDriver;
use SolutionForest\FilamentFirewall\Ai\Drivers\LaravelAiDriver;

/**
 * Resolves the configured AI connection (`filament-firewall.ai.connection`) to a driver.
 *
 * Built-in drivers: `laravel_ai` (laravel/ai) and `cli` (local subscription CLIs). Register more with `extend()` at boot, e.g. to bridge laravel/ai or Prism:
 * `app(AiManager::class)->extend('prism', fn (array $config): AiDriver => new PrismDriver($config));`
 */
final class AiManager
{
    /** @var array<string, Closure(array<array-key, mixed>): AiDriver> */
    private static array $customCreators = [];

    /**
     * @param  Closure(array<array-key, mixed>): AiDriver  $creator  Receives the connection's config array.
     */
    public function extend(string $driver, Closure $creator): void
    {
        self::$customCreators[$driver] = $creator;
    }

    public function forgetExtensions(): void
    {
        self::$customCreators = [];
    }

    /**
     * AI is on when `ai.enabled` is true and, if `ai.feature` names a Laravel Pennant feature, that feature is
     * active for the global (null) scope. The Pennant result is cached for `ai.feature_cache_seconds` so the
     * firewall's request path never queries Pennant storage. A configured feature without Pennant installed
     * keeps AI off (fail safe).
     */
    public function enabled(): bool
    {
        if (! (bool) config('filament-firewall.ai.enabled', false)) {
            return false;
        }

        $feature = $this->featureName();

        if ($feature === null) {
            return true;
        }

        if (! class_exists(Feature::class)) {
            return false;
        }

        $rawTtl = config('filament-firewall.ai.feature_cache_seconds', 30);
        $ttl = max(0, is_numeric($rawTtl) ? (int) $rawTtl : 30);

        if ($ttl === 0) {
            return Feature::for(null)->active($feature);
        }

        return $this->cache()->remember(
            $this->featureCacheKey($feature),
            $ttl,
            static fn (): int => Feature::for(null)->active($feature) ? 1 : 0,
        ) === 1;
    }

    /**
     * Forget the cached Pennant result (call after toggling the feature to apply it immediately).
     */
    public function forgetFeatureCache(): void
    {
        $feature = $this->featureName();

        if ($feature !== null) {
            $this->cache()->forget($this->featureCacheKey($feature));
        }
    }

    public function featureName(): ?string
    {
        $feature = config('filament-firewall.ai.feature');

        return is_string($feature) && trim($feature) !== '' ? trim($feature) : null;
    }

    private function featureCacheKey(string $feature): string
    {
        $prefix = config('filament-firewall.cache.prefix', 'filament_firewall');

        return (is_string($prefix) && trim($prefix) !== '' ? trim($prefix) : 'filament_firewall').':ai:feature:'.sha1($feature);
    }

    private function cache(): CacheRepository
    {
        $storeName = config('filament-firewall.cache.store');

        return is_string($storeName) && trim($storeName) !== '' ? Cache::store(trim($storeName)) : Cache::store();
    }

    /**
     * @throws AiException When the connection is missing or misconfigured.
     */
    public function driver(?string $connection = null): AiDriver
    {
        $name = $connection ?? $this->connectionName();
        $config = config("filament-firewall.ai.connections.{$name}");

        if (! is_array($config)) {
            throw new AiException("AI connection [{$name}] is not defined in filament-firewall.ai.connections.");
        }

        $driver = $config['driver'] ?? null;

        if (! is_string($driver) || $driver === '') {
            throw new AiException("AI connection [{$name}] has no `driver`.");
        }

        if (isset(self::$customCreators[$driver])) {
            return (self::$customCreators[$driver])($config);
        }

        return match ($driver) {
            'laravel_ai' => LaravelAiDriver::fromConfig($config),
            'cli' => CliDriver::fromConfig($config),
            default => throw new AiException("Unsupported AI driver [{$driver}] for connection [{$name}]."),
        };
    }

    public function connectionName(): string
    {
        $name = config('filament-firewall.ai.connection', 'default');

        return is_string($name) && trim($name) !== '' ? trim($name) : 'default';
    }
}
