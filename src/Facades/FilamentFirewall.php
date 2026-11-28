<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Facades;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use SolutionForest\FilamentFirewall\Data\FirewallDecision;
use SolutionForest\FilamentFirewall\Enums\FirewallMode;
use SolutionForest\FilamentFirewall\FilamentFirewall as FilamentFirewallManager;
use SolutionForest\FilamentFirewall\Models\FirewallRule;

/**
 * @method static void resolveScopeUsing(?Closure $resolver)
 * @method static ?string resolveScope(Request $request)
 * @method static FirewallDecision evaluate(Request $request, FirewallMode $mode = FirewallMode::Protect, ?string $scope = null, bool $applyRateLimit = true, bool $resolveScope = true)
 * @method static bool withinAllowlist(string $ip, ?string $scope = null)
 * @method static bool withinBlocklist(string $ip, ?string $scope = null)
 * @method static bool wouldLockOutCurrentRequest(string $ip, ?int $prefixSize, ?string $scope = null, ?Request $request = null)
 * @method static bool wouldLoseAllowlistAccess(list<int> $removedRuleIds, ?string $replacementCidr = null, ?string $scope = null, ?Request $request = null)
 * @method static void ban(string $ip, int $minutes = 60, string $reason = 'Banned', string $source = FirewallRule::SOURCE_BAN, ?string $scope = null)
 * @method static int unban(string $ip, ?string $scope = null)
 * @method static void invalidateCache(?string $scope = null)
 *
 * @see FilamentFirewallManager
 */
final class FilamentFirewall extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return FilamentFirewallManager::class;
    }
}
