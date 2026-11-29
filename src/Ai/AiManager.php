<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Ai;

use Closure;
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

    public function enabled(): bool
    {
        return (bool) config('filament-firewall.ai.enabled', false);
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
