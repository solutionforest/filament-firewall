<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Commands;

use Illuminate\Console\Command;
use SolutionForest\FilamentFirewall\Ai\AiManager;
use SolutionForest\FilamentFirewall\Services\AiReviewService;

/**
 * Sends recent blocked traffic to the configured AI connection and stores verdicts for admin review.
 */
final class AiReviewCommand extends Command
{
    protected $signature = 'filament-firewall:ai-review
        {--scope= : Only review this tenant/site scope}
        {--global : Only review global (unscoped) traffic}
        {--limit= : Maximum subjects to review in this run}
        {--force : Run even when filament-firewall.ai.enabled is false}';

    protected $description = 'Review recent blocked traffic with the configured AI model.';

    public function handle(AiManager $ai, AiReviewService $reviews): int
    {
        if (! $ai->enabled() && ! (bool) $this->option('force')) {
            $this->components->warn('AI review is disabled (filament-firewall.ai.enabled). Use --force to run anyway.');

            return self::SUCCESS;
        }

        $rawScope = $this->option('scope');
        $scope = is_string($rawScope) && trim($rawScope) !== '' ? trim($rawScope) : null;
        $filterScope = $scope !== null || (bool) $this->option('global');
        $rawLimit = $this->option('limit');
        $limit = is_numeric($rawLimit) ? max(1, (int) $rawLimit) : null;

        $report = $reviews->run($scope, $filterScope, $limit);

        foreach ($report->errors as $error) {
            $this->components->error($error);
        }

        if ($report->budgetExhausted) {
            $this->components->warn('Daily AI call budget reached (filament-firewall.ai.budget.max_calls_per_day).');
        }

        $this->components->info(sprintf(
            'AI review: %d candidate(s), %d reviewed, %d auto-banned, %d awaiting ban approval, %d model call(s).',
            $report->candidates,
            $report->reviewed,
            $report->autoBanned,
            $report->awaitingApproval,
            $report->calls,
        ));

        return $report->errors === [] ? self::SUCCESS : self::FAILURE;
    }
}
