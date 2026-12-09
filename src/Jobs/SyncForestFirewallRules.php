<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use SolutionForest\FilamentFirewall\Connector\ForestFirewallConnector;

/**
 * Pulls and verifies signed fleet rules from the ForestFirewall Control Plane.
 */
final class SyncForestFirewallRules implements ShouldQueue
{
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;

    public int $tries = 3;

    public function handle(ForestFirewallConnector $connector): void
    {
        $connector->pullRules();
    }
}
