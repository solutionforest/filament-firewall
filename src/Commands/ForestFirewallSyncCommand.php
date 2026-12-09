<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Commands;

use Illuminate\Console\Command;
use SolutionForest\FilamentFirewall\Connector\ForestFirewallConnector;
use Throwable;

/**
 * Pulls and verifies signed fleet rules from the ForestFirewall Control Plane.
 */
final class ForestFirewallSyncCommand extends Command
{
    protected $signature = 'filament-firewall:forest-sync';

    protected $description = 'Sync signed fleet rules from the configured ForestFirewall Control Plane.';

    public function handle(ForestFirewallConnector $connector): int
    {
        if (! $connector->enabled()) {
            $this->components->warn('ForestFirewall connector is disabled (filament-firewall.connector.enabled/url/token).');

            return self::SUCCESS;
        }

        try {
            $applied = $connector->pullRules();
        } catch (Throwable $exception) {
            $this->components->error($exception->getMessage());

            return self::FAILURE;
        }

        $this->components->info(sprintf('ForestFirewall: %d signed fleet rule(s) applied.', $applied));

        return self::SUCCESS;
    }
}
