<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Support;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\URL;
use SolutionForest\FilamentFirewall\Ai\AiManager;
use SolutionForest\FilamentFirewall\Data\FirewallDecision;
use SolutionForest\FilamentFirewall\Services\AutoBanService;
use Symfony\Component\Routing\Exception\RouteNotFoundException;

/**
 * Signed, short-lived links to the visitor unblock appeal form. The signature covers a keyed hash of the
 * visitor's ban subject, so a link only works from the IP (or IPv6 /64) it was issued to.
 */
final class AppealLink
{
    public const string ROUTE = 'filament-firewall.appeal';

    public static function enabled(): bool
    {
        return (bool) config('filament-firewall.ai.appeals.enabled', true)
            && app(AiManager::class)->enabled();
    }

    public static function path(): string
    {
        $path = config('filament-firewall.ai.appeals.path', 'firewall/appeal');

        return is_string($path) && trim($path, '/ ') !== '' ? strtolower(trim($path, '/ ')) : 'firewall/appeal';
    }

    /**
     * Appeal URL to show in a block response, or null when this block is not appealable.
     */
    public static function forBlockedRequest(Request $request, FirewallDecision $decision): ?string
    {
        if ($decision->allowed || $decision->statusCode !== 403 || ! $request->isMethod('GET')) {
            return null;
        }

        $reasons = config('filament-firewall.ai.appeals.reasons', ['deny_rule', 'auto_ban']);

        if (! is_array($reasons) || ! in_array($decision->reason, $reasons, true) || ! self::enabled()) {
            return null;
        }

        $hash = self::subjectHash(IpAddress::fromRequest($request));

        if ($hash === null) {
            return null;
        }

        $rawTtl = config('filament-firewall.ai.appeals.link_ttl_minutes', 60);
        $ttl = max(1, is_numeric($rawTtl) ? (int) $rawTtl : 60);

        try {
            return URL::temporarySignedRoute(self::ROUTE, now()->addMinutes($ttl), array_filter([
                'h' => $hash,
                's' => $decision->scope,
            ], static fn (?string $value): bool => $value !== null));
        } catch (RouteNotFoundException) {
            return null;
        }
    }

    /**
     * Keyed hash of the IP's ban subject, or null for an unusable IP.
     */
    public static function subjectHash(string $ip): ?string
    {
        $subject = app(AutoBanService::class)->subject($ip);

        if ($subject === '') {
            return null;
        }

        $key = config('app.key');
        $secret = is_string($key) && $key !== '' ? $key : 'filament-firewall';

        return substr(hash_hmac('sha256', 'filament-firewall-appeal|'.$subject, $secret), 0, 32);
    }
}
