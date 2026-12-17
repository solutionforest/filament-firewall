<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\Middleware\WithoutOverlapping;
use SolutionForest\FilamentFirewall\Ai\AiManager;
use SolutionForest\FilamentFirewall\Services\AiReviewService;

/**
 * Queued AI review of one scope's recent blocked traffic, dispatched shortly after a request is blocked so a
 * verdict (and, per `auto_ban.mode`, a ban or a recommendation) is ready before the subject's next requests.
 * Uses the same pipeline as the scheduled `filament-firewall:ai-review` command: `min_events`, the reuse
 * window, the daily budget and the auto-ban caps all apply.
 */
final class RunAiReview implements ShouldQueue
{
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;

    public int $tries = 1;

    public function __construct(public ?string $scope = null) {}

    /**
     * @return list<object>
     */
    public function middleware(): array
    {
        // A review already running for this scope will pick up the same events; drop the duplicate.
        return [(new WithoutOverlapping('filament-firewall-ai-review:'.($this->scope ?? 'global')))->dontRelease()->expireAfter(600)];
    }

    public function handle(AiManager $ai, AiReviewService $reviews): void
    {
        if (! $ai->enabled()) {
            return;
        }

        $reviews->run($this->scope, filterScope: true);
    }
}
