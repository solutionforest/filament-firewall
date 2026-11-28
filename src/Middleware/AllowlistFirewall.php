<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Middleware;

use SolutionForest\FilamentFirewall\Enums\FirewallMode;

/**
 * Allowlist mode middleware: blocks all traffic unless the client IP matches an active
 * Allow rule or configured bypass IP/CIDR (ideal for locking down admin panels to VPN/office IPs).
 */
class AllowlistFirewall extends ProtectWithFirewall
{
    protected function mode(): FirewallMode
    {
        return FirewallMode::Allowlist;
    }
}
