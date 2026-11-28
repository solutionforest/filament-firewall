<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Services;

use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Database\QueryException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use SolutionForest\FilamentFirewall\Data\FirewallDecision;
use SolutionForest\FilamentFirewall\Enums\FirewallMode;
use SolutionForest\FilamentFirewall\Events\FirewallBlocked;
use SolutionForest\FilamentFirewall\Models\FirewallEvent;
use SolutionForest\FilamentFirewall\Support\IpAddress;

/**
 * Evaluates incoming HTTP requests against bypass lists, cached allow/deny CIDR rules,
 * fail2ban auto-bans, scanner probes, and optional rate limits with zero DB queries on the hot path.
 */
final class FirewallEvaluator
{
    public function __construct(
        private readonly RuleRepository $rules,
        private readonly ProbeDetector $probes,
        private readonly AutoBanService $autoBan,
    ) {}

    public function evaluate(
        Request $request,
        FirewallMode $mode = FirewallMode::Protect,
        ?string $scope = null,
        bool $applyRateLimit = true,
    ): FirewallDecision {
        if (! (bool) config('filament-firewall.enabled', true)) {
            return FirewallDecision::allow('disabled');
        }

        if ($this->isBypassedPath($request)) {
            return FirewallDecision::allow('bypass_path');
        }

        $ip = IpAddress::fromRequest($request);

        if ($ip === '' || $this->isBypassedIp($ip)) {
            return FirewallDecision::allow('bypass_ip');
        }

        $compiled = $this->rules->activeCidrs($scope);

        // Explicit Allow rules always win over Deny rules, Allowlist mode, auto-bans, and probes.
        if (IpAddress::matches($ip, $compiled['allow'])) {
            return FirewallDecision::allow('allow_rule');
        }

        if (IpAddress::matches($ip, $compiled['deny'])) {
            return $this->deny($request, $ip, FirewallEvent::REASON_DENY_RULE, 403, $scope);
        }

        if ($mode === FirewallMode::Allowlist) {
            return $this->deny($request, $ip, FirewallEvent::REASON_NOT_ALLOWLISTED, 403, $scope);
        }

        if ($this->autoBan->isBanned($ip, $scope)) {
            return $this->deny($request, $ip, FirewallEvent::REASON_AUTO_BAN, 403, $scope);
        }

        if ($this->probes->isProbe($request)) {
            $this->autoBan->recordStrike($ip, FirewallEvent::REASON_PROBE, $scope);
            $probeStatus = $this->configInt('filament-firewall.probes.status_code', 404);

            return $this->deny($request, $ip, FirewallEvent::REASON_PROBE, $probeStatus, $scope);
        }

        if ($applyRateLimit && (bool) config('filament-firewall.rate_limit.enabled', true) && ! $this->isRateLimitExempt($request)) {
            $maxAttempts = max(1, $this->configInt('filament-firewall.rate_limit.max_attempts', 120));
            $decaySeconds = max(1, $this->configInt('filament-firewall.rate_limit.decay_seconds', 60));
            $rateKey = $this->prefix().':rl:'.($scope ?? 'global').':'.sha1($ip);

            if (RateLimiter::tooManyAttempts($rateKey, $maxAttempts)) {
                if ((bool) config('filament-firewall.rate_limit.count_toward_auto_ban', false)) {
                    $this->autoBan->recordStrike($ip, FirewallEvent::REASON_RATE_LIMIT, $scope);
                }

                return $this->deny($request, $ip, FirewallEvent::REASON_RATE_LIMIT, 429, $scope);
            }

            RateLimiter::hit($rateKey, $decaySeconds);
        }

        return FirewallDecision::allow();
    }

    public function isBypassedIp(string $ip): bool
    {
        $raw = config('filament-firewall.bypass.ips', ['127.0.0.1', '::1']);
        /** @var list<string> $ips */
        $ips = [];

        if (is_array($raw)) {
            foreach ($raw as $entry) {
                if (is_string($entry) && trim($entry) !== '') {
                    $ips[] = trim($entry);
                }
            }
        }

        return $ips !== [] && IpAddress::matches($ip, $ips);
    }

    private function isBypassedPath(Request $request): bool
    {
        return $this->pathMatchesConfig($request, 'filament-firewall.bypass.paths');
    }

    /**
     * Livewire update/asset endpoints (and other configured paths) are excluded from the public rate limit:
     * a few admins polling behind a shared NAT IP would otherwise exhaust it within a minute.
     */
    private function isRateLimitExempt(Request $request): bool
    {
        // Defaults apply when an older published config lacks the key.
        return $this->pathMatchesConfig($request, 'filament-firewall.rate_limit.except_paths', ['livewire/*', 'livewire-*/*']);
    }

    /**
     * @param  list<string>  $default
     */
    private function pathMatchesConfig(Request $request, string $configKey, array $default = []): bool
    {
        $raw = config($configKey, $default);

        if (! is_array($raw) || $raw === []) {
            return false;
        }

        $path = ltrim(strtolower(rawurldecode($request->getPathInfo())), '/');

        foreach ($raw as $pattern) {
            if (! is_string($pattern) || trim($pattern) === '') {
                continue;
            }

            if (Str::is(ltrim(strtolower(trim($pattern)), '/'), $path)) {
                return true;
            }
        }

        return false;
    }

    private function deny(Request $request, string $ip, string $reason, int $statusCode, ?string $scope): FirewallDecision
    {
        $path = mb_substr($request->getRequestUri(), 0, 512);
        $method = mb_substr(strtoupper($request->getMethod()), 0, 10);

        FirewallBlocked::dispatch($ip, $reason, $method, $path, $statusCode, $scope);

        $this->recordEvent($request, $ip, $reason, $method, $path, $statusCode, $scope);

        return FirewallDecision::block($reason, $statusCode);
    }

    private function recordEvent(
        Request $request,
        string $ip,
        string $reason,
        string $method,
        string $path,
        int $statusCode,
        ?string $scope,
    ): void {
        if (! (bool) config('filament-firewall.events.enabled', true)) {
            return;
        }

        $dedupeSeconds = max(0, $this->configInt('filament-firewall.events.dedupe_seconds', 60));

        if ($dedupeSeconds > 0) {
            $dedupeKey = $this->prefix().':evt:'.($scope ?? 'global').':'.sha1($ip.'|'.$reason);

            if (! $this->store()->add($dedupeKey, true, $dedupeSeconds)) {
                return;
            }
        }

        $userAgent = $request->userAgent();

        try {
            FirewallEvent::query()->create([
                'scope' => $scope,
                'ip' => $ip,
                'reason' => $reason,
                'method' => $method,
                'path' => $path,
                'user_agent' => is_string($userAgent) && $userAgent !== '' ? mb_substr($userAgent, 0, 255) : null,
                'status_code' => $statusCode,
                'created_at' => now(),
            ]);
        } catch (QueryException) {
            // Never crash a block response if migrations have not run yet.
        }
    }

    private function prefix(): string
    {
        $raw = config('filament-firewall.cache.prefix', 'filament_firewall');

        return is_string($raw) && trim($raw) !== '' ? trim($raw) : 'filament_firewall';
    }

    private function configInt(string $key, int $default): int
    {
        $raw = config($key, $default);

        return is_int($raw) ? $raw : (is_numeric($raw) ? (int) $raw : $default);
    }

    private function store(): CacheRepository
    {
        $storeName = config('filament-firewall.cache.store');

        return is_string($storeName) && trim($storeName) !== ''
            ? Cache::store(trim($storeName))
            : Cache::store();
    }
}
