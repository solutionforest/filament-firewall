<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Listeners;

use Illuminate\Contracts\Cache\Repository;
use Illuminate\Support\Facades\Cache;
use SolutionForest\FilamentFirewall\Ai\AiManager;
use SolutionForest\FilamentFirewall\Events\FirewallBlocked;
use SolutionForest\FilamentFirewall\Jobs\RunAiReview;

/**
 * Runs on the request path, so it only does a cache `add()` and a queue push: the blocked request is answered
 * at once and the AI decides off-request whether the subject's next requests are blocked.
 *
 * Skipped when the queue connection is `sync` (that would put the AI call on the request path); the scheduled
 * review still covers those apps.
 */
final readonly class QueueAiReview
{
    public function __construct(
        private AiManager $ai,
    ) {}

    public function handle(FirewallBlocked $event): void
    {
        if (! (bool) config('filament-firewall.ai.enabled', false) || ! (bool) config('filament-firewall.ai.review.queue.enabled', true)) {
            return;
        }

        $connection = self::connection();

        if (config('queue.connections.'.$connection.'.driver') === 'sync' || ! $this->ai->enabled()) {
            return;
        }

        $debounce = max(1, self::configInt('debounce_seconds', 60));

        // At most one queued review per scope per debounce window, however many requests are blocked.
        if (! self::cache()->add(self::prefix().':ai:queued:'.($event->scope ?? 'global'), 1, $debounce)) {
            return;
        }

        $queue = config('filament-firewall.ai.review.queue.queue');

        RunAiReview::dispatch($event->scope)
            ->onConnection($connection)
            ->onQueue(is_string($queue) && trim($queue) !== '' ? trim($queue) : null)
            ->delay(now()->addSeconds(max(0, self::configInt('delay_seconds', 10))));
    }

    private static function connection(): string
    {
        $configured = config('filament-firewall.ai.review.queue.connection');

        if (is_string($configured) && trim($configured) !== '') {
            return trim($configured);
        }

        $default = config('queue.default');

        return is_string($default) && $default !== '' ? $default : 'sync';
    }

    private static function cache(): Repository
    {
        $storeName = config('filament-firewall.cache.store');

        return is_string($storeName) && trim($storeName) !== '' ? Cache::store(trim($storeName)) : Cache::store();
    }

    private static function prefix(): string
    {
        $raw = config('filament-firewall.cache.prefix', 'filament_firewall');

        return is_string($raw) && trim($raw) !== '' ? trim($raw) : 'filament_firewall';
    }

    private static function configInt(string $key, int $default): int
    {
        $value = config('filament-firewall.ai.review.queue.'.$key, $default);

        return is_int($value) ? $value : (is_numeric($value) ? (int) $value : $default);
    }
}
