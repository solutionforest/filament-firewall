<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall;

use Closure;
use Illuminate\Http\Request;
use SolutionForest\FilamentFirewall\Data\FirewallDecision;
use SolutionForest\FilamentFirewall\Enums\FirewallMode;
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

    public function ban(
        string $ip,
        int $minutes = 60,
        string $reason = 'Banned',
        string $source = FirewallRule::SOURCE_MANUAL,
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
