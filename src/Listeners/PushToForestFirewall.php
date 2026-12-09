<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Listeners;

use SolutionForest\FilamentFirewall\Connector\ForestFirewallConnector;
use SolutionForest\FilamentFirewall\Events\FirewallBlocked;

/**
 * Forwards app-layer blocked requests to the optional ForestFirewall Control Plane connector.
 */
final readonly class PushToForestFirewall
{
    public function __construct(
        private ForestFirewallConnector $connector,
    ) {}

    public function handle(FirewallBlocked $event): void
    {
        $this->connector->pushBlockedRequest($event);
    }
}
