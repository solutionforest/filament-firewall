<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Commands;

use Illuminate\Console\Command;
use SolutionForest\FilamentFirewall\FilamentFirewall;
use SolutionForest\FilamentFirewall\Support\IpAddress;

/**
 * Emergency CLI command to unban an IP address (clears cache bans + active deny rules).
 */
final class UnbanIpCommand extends Command
{
    protected $signature = 'filament-firewall:unban
        {ip : IPv4 or IPv6 address to unban}
        {--scope= : Optional tenant/site scope}';

    protected $description = 'Clear cache auto-bans and active deny rules for an IP address.';

    public function handle(FilamentFirewall $firewall): int
    {
        $rawIp = $this->argument('ip');
        $ip = is_string($rawIp) ? IpAddress::normalize($rawIp) : '';

        if ($ip === '' || ! IpAddress::isValid($ip)) {
            $this->components->error('Please provide a valid IPv4 or IPv6 address.');

            return self::FAILURE;
        }

        $rawScope = $this->option('scope');
        $scope = is_string($rawScope) && trim($rawScope) !== '' ? trim($rawScope) : null;

        $removed = $firewall->unban($ip, $scope);

        $this->components->info(sprintf(
            'Cleared cache ban and removed %d deny rule(s) for [%s]%s.',
            $removed,
            $ip,
            $scope !== null ? " (scope: {$scope})" : '',
        ));

        return self::SUCCESS;
    }
}
