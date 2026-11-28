<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Middleware\Concerns;

use Illuminate\Http\Request;
use SolutionForest\FilamentFirewall\Data\FirewallDecision;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;

/**
 * Evaluates panel requests using the active panel plugin's `scopeUsing()` callback when set,
 * falling back to the global `FilamentFirewall::resolveScopeUsing()` resolver otherwise.
 * Panel requests skip the public rate limit unless `rate_limit.apply_to_panels` is enabled
 * (Livewire polling from many admins behind one NAT would otherwise trip it).
 */
trait EvaluatesWithPanelScope
{
    protected function evaluateRequest(Request $request, ?string $scope): FirewallDecision
    {
        $plugin = FilamentFirewallPlugin::current();
        $usePanelScope = $scope === null && $plugin !== null && $plugin->hasScopeResolver();

        return $this->firewall->evaluate(
            request: $request,
            mode: $this->mode(),
            scope: $usePanelScope ? $plugin->resolvePanelScope() : $scope,
            applyRateLimit: (bool) config('filament-firewall.rate_limit.apply_to_panels', false),
            resolveScope: ! $usePanelScope,
        );
    }
}
