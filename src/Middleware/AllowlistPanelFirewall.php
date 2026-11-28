<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Middleware;

use SolutionForest\FilamentFirewall\Middleware\Concerns\EvaluatesWithPanelScope;

/**
 * Allowlist mode middleware registered by FilamentFirewallPlugin::protectPanel(FirewallMode::Allowlist) (panel-scope aware).
 */
class AllowlistPanelFirewall extends AllowlistFirewall
{
    use EvaluatesWithPanelScope;
}
