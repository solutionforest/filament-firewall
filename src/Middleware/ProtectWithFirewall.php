<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Http\Response as LaravelResponse;
use SolutionForest\FilamentFirewall\Data\FirewallDecision;
use SolutionForest\FilamentFirewall\Enums\FirewallMode;
use SolutionForest\FilamentFirewall\FilamentFirewall;
use SolutionForest\FilamentFirewall\Support\AppealLink;
use Symfony\Component\HttpFoundation\Response;

/**
 * Protect mode middleware (default): allows normal visitors while blocking deny rules,
 * cache-backed auto-bans, scanner probes, and excessive origin traffic without starting a session.
 */
class ProtectWithFirewall
{
    public function __construct(
        protected readonly FilamentFirewall $firewall,
    ) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next, ?string $scope = null): Response
    {
        $decision = $this->evaluateRequest($request, $scope);

        if (! $decision->allowed) {
            $message = match ($decision->statusCode) {
                404 => 'Not Found',
                429 => 'Too Many Requests',
                default => 'Forbidden',
            };

            $appealUrl = AppealLink::forBlockedRequest($request, $decision);

            if ($appealUrl !== null) {
                $message .= "\n\nIf you think this is a mistake, you can ask for access here:\n".$appealUrl."\n";
            }

            return new LaravelResponse($message, $decision->statusCode, [
                'Content-Type' => 'text/plain; charset=UTF-8',
                'Cache-Control' => 'no-store, private',
            ]);
        }

        return $next($request);
    }

    protected function evaluateRequest(Request $request, ?string $scope): FirewallDecision
    {
        return $this->firewall->evaluate(
            request: $request,
            mode: $this->mode(),
            scope: $scope,
        );
    }

    protected function mode(): FirewallMode
    {
        return FirewallMode::Protect;
    }
}
