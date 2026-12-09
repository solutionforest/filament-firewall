<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Listeners;

use SolutionForest\FilamentFirewall\Connector\ForestFirewallConnector;
use SolutionForest\FilamentFirewall\FilamentFirewall;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Support\IpAddress;

/**
 * Optional bridge for `solution-forest/filament-loginguard`: when LoginLockedOut fires,
 * automatically bans the attacking IP at the firewall layer (unless bypassed or allowlisted).
 */
final readonly class HandleLoginLockedOut
{
    public function __construct(
        private FilamentFirewall $firewall,
        private ForestFirewallConnector $connector,
    ) {}

    public function handle(object $event): void
    {
        if (! (bool) config('filament-firewall.integrations.loginguard.auto_ban_on_lockout', true)) {
            return;
        }

        if (! property_exists($event, 'ip') || ! is_string($event->ip)) {
            return;
        }

        $ip = IpAddress::normalize($event->ip);

        if ($ip === '' || $this->firewall->withinAllowlist($ip)) {
            return;
        }

        $rawMinutes = config('filament-firewall.integrations.loginguard.ban_minutes', 60);
        $minutes = max(1, is_int($rawMinutes) ? $rawMinutes : (is_numeric($rawMinutes) ? (int) $rawMinutes : 60));

        $this->firewall->ban(
            ip: $ip,
            minutes: $minutes,
            reason: 'Auto-banned after login lockout',
            source: FirewallRule::SOURCE_LOGINGUARD,
        );

        $this->connector->pushLoginLockout($ip);
    }
}
