<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Middleware;

use SolutionForest\FilamentFirewall\Middleware\Concerns\EvaluatesWithPanelScope;

/**
 * Protect mode middleware registered by FilamentFirewallPlugin::protectPanel() (panel-scope aware).
 */
class ProtectPanelWithFirewall extends ProtectWithFirewall
{
    use EvaluatesWithPanelScope;
}
