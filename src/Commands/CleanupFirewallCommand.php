<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Commands;

use Illuminate\Console\Command;
use Illuminate\Database\QueryException;
use SolutionForest\FilamentFirewall\Models\FirewallAiReview;
use SolutionForest\FilamentFirewall\Models\FirewallEvent;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Services\RuleRepository;

/**
 * Prunes expired temporary firewall rules and blocked-request events older than retention_days.
 */
final class CleanupFirewallCommand extends Command
{
    protected $signature = 'filament-firewall:cleanup
        {--days= : Override event retention window in days}';

    protected $description = 'Remove expired temporary firewall rules and prune old firewall event logs.';

    public function handle(RuleRepository $rules): int
    {
        $expiredRules = FirewallRule::query()
            ->whereNotNull('expires_at')
            ->where('expires_at', '<=', now())
            ->forceDelete();

        if ($expiredRules > 0) {
            $rules->invalidate();
        }

        $daysOption = $this->option('days');
        $configuredDays = config('filament-firewall.events.retention_days', 30);
        $days = is_numeric($daysOption)
            ? max(1, (int) $daysOption)
            : max(1, is_int($configuredDays) ? $configuredDays : (is_numeric($configuredDays) ? (int) $configuredDays : 30));

        $prunedEvents = FirewallEvent::query()
            ->where('created_at', '<', now()->subDays($days))
            ->delete();

        $rawReviewDays = config('filament-firewall.ai.review.retention_days', 90);
        $reviewDays = max(1, is_numeric($rawReviewDays) ? (int) $rawReviewDays : 90);

        try {
            $prunedReviews = FirewallAiReview::query()
                ->where('created_at', '<', now()->subDays($reviewDays))
                ->delete();
        } catch (QueryException) {
            // The AI reviews migration has not run (published migrations from an older release).
            $prunedReviews = 0;
        }

        $this->components->info(sprintf(
            'Cleaned up %d expired firewall rule(s), %d event(s) older than %d day(s) and %d AI review(s).',
            is_int($expiredRules) ? $expiredRules : 0,
            is_int($prunedEvents) ? $prunedEvents : 0,
            $days,
            is_int($prunedReviews) ? $prunedReviews : 0,
        ));

        return self::SUCCESS;
    }
}
