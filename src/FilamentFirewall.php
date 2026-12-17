<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall;

use Closure;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\QueryException;
use Illuminate\Http\Request;
use SolutionForest\FilamentFirewall\Data\FirewallDecision;
use SolutionForest\FilamentFirewall\Enums\FirewallMode;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Services\AutoBanService;
use SolutionForest\FilamentFirewall\Services\FirewallEvaluator;
use SolutionForest\FilamentFirewall\Services\RuleRepository;
use SolutionForest\FilamentFirewall\Support\IpAddress;

/**
 * Facade manager for Filament Firewall: programmatic allow/deny checks, banning/unbanning,
 * cache invalidation, and pluggable multi-tenant / multi-site scope resolution.
 */
final class FilamentFirewall
{
    /** @var (Closure(Request): ?string)|null */
    private static ?Closure $requestScopeResolver = null;

    public function __construct(
        private readonly RuleRepository $rules,
        private readonly AutoBanService $autoBan,
        private readonly FirewallEvaluator $evaluator,
    ) {}

    /**
     * Register a boot-time callback that resolves the tenant/site scope for an incoming HTTP request
     * (e.g. `fn (Request $request): ?string => $site ? 'site:'.$site->id : null`).
     *
     * @param  (Closure(Request): ?string)|null  $resolver
     */
    public function resolveScopeUsing(?Closure $resolver): void
    {
        self::$requestScopeResolver = $resolver;
    }

    public function hasScopeResolver(): bool
    {
        return self::$requestScopeResolver instanceof Closure;
    }

    public function resolveScope(Request $request): ?string
    {
        if (! self::$requestScopeResolver instanceof Closure) {
            return null;
        }

        $scope = (self::$requestScopeResolver)($request);

        return is_string($scope) && trim($scope) !== '' ? trim($scope) : null;
    }

    public function evaluate(
        Request $request,
        FirewallMode $mode = FirewallMode::Protect,
        ?string $scope = null,
        bool $applyRateLimit = true,
        bool $resolveScope = true,
    ): FirewallDecision {
        return $this->evaluator->evaluate(
            request: $request,
            mode: $mode,
            scope: $scope ?? ($resolveScope ? $this->resolveScope($request) : null),
            applyRateLimit: $applyRateLimit,
        );
    }

    public function withinAllowlist(string $ip, ?string $scope = null): bool
    {
        $canonical = IpAddress::normalize($ip);

        if ($canonical === '') {
            return false;
        }

        if ($this->evaluator->isBypassedIp($canonical)) {
            return true;
        }

        return IpAddress::matches($canonical, $this->rules->activeCidrs($scope)['allow']);
    }

    public function withinBlocklist(string $ip, ?string $scope = null): bool
    {
        $canonical = IpAddress::normalize($ip);

        if ($canonical === '') {
            return false;
        }

        if ($this->autoBan->isBanned($canonical, $scope)) {
            return true;
        }

        return IpAddress::matches($canonical, $this->rules->activeCidrs($scope)['deny']);
    }

    /**
     * Guard against an admin accidentally locking themselves out by adding a Deny rule covering their own IP.
     */
    public function wouldLockOutCurrentRequest(string $ip, ?int $prefixSize, ?string $scope = null, ?Request $request = null): bool
    {
        $currentIp = IpAddress::fromRequest($request);

        if ($currentIp === '' || $this->evaluator->isBypassedIp($currentIp)) {
            return false;
        }

        if ($this->withinAllowlist($currentIp, $scope)) {
            return false;
        }

        try {
            $cidr = IpAddress::formatCidr($ip, $prefixSize);
        } catch (\InvalidArgumentException) {
            return false;
        }

        return IpAddress::matches($currentIp, [$cidr]);
    }

    /**
     * Allowlist-mode guard: would removing (or editing) these Allow rules leave the current client IP without
     * any active Allow rule, i.e. lock the admin out of an Allowlist-protected panel?
     *
     * @param  list<int>  $removedRuleIds  Allow rules being deleted or edited.
     * @param  string|null  $replacementCidr  CIDR an edited rule will allow afterwards (null when it no longer allows).
     */
    public function wouldLoseAllowlistAccess(array $removedRuleIds, ?string $replacementCidr = null, ?string $scope = null, ?Request $request = null): bool
    {
        $currentIp = IpAddress::fromRequest($request);

        if ($currentIp === '' || $this->evaluator->isBypassedIp($currentIp)) {
            return false;
        }

        // Not currently admitted by an Allow rule: these changes cannot be what locks the admin out.
        if (! IpAddress::matches($currentIp, $this->rules->activeCidrs($scope)['allow'])) {
            return false;
        }

        $remaining = [];

        try {
            $rows = FirewallRule::query()
                ->active()
                ->where('action', RuleAction::Allow->value)
                ->where(static function (Builder $query) use ($scope): void {
                    $query->whereNull('scope');

                    if ($scope !== null) {
                        $query->orWhere('scope', $scope);
                    }
                })
                ->when($removedRuleIds !== [], static fn (Builder $query): Builder => $query->whereKeyNot($removedRuleIds))
                ->get(['id', 'ip', 'prefix_size']);
        } catch (QueryException) {
            return false;
        }

        foreach ($rows as $row) {
            try {
                $remaining[] = $row->cidr();
            } catch (\InvalidArgumentException) {
                continue;
            }
        }

        if ($replacementCidr !== null && $replacementCidr !== '') {
            $remaining[] = $replacementCidr;
        }

        return ! IpAddress::matches($currentIp, $remaining);
    }

    public function ban(
        string $ip,
        int $minutes = 60,
        string $reason = 'Banned',
        string $source = FirewallRule::SOURCE_BAN,
        ?string $scope = null,
    ): void {
        $this->autoBan->ban($ip, $minutes, $reason, $source, $scope);
    }

    public function unban(string $ip, ?string $scope = null): int
    {
        return $this->autoBan->unban($ip, $scope);
    }

    public function invalidateCache(?string $scope = null): void
    {
        $this->rules->invalidate($scope);
    }
}
