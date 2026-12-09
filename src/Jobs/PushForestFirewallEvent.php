<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use SolutionForest\FilamentFirewall\Connector\ForestFirewallConnector;

/**
 * Pushes one app-layer security event to the ForestFirewall Control Plane off the request path.
 */
final class PushForestFirewallEvent implements ShouldQueue
{
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;

    public int $tries = 3;

    /**
     * @param  array<mixed, mixed>  $event
     */
    public function __construct(public array $event) {}

    public function handle(ForestFirewallConnector $connector): void
    {
        $connector->deliverEvent($this->event);
    }
}
