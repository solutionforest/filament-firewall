<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Support;

use Illuminate\Http\Request;
use InvalidArgumentException;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * IPv4 & IPv6 canonicalization, CIDR formatting, matching, and proxy-aware IP extraction.
 */
final class IpAddress
{
    public static function normalize(?string $ip): string
    {
        $trimmed = trim((string) $ip);

        if ($trimmed === '') {
            return '';
        }

        $binary = @inet_pton($trimmed);

        if ($binary === false) {
            return $trimmed;
        }

        // Reduce IPv4-mapped IPv6 (e.g. ::ffff:1.2.3.4) to canonical IPv4.
        if (str_starts_with($binary, str_repeat("\0", 10)."\xff\xff")) {
            $binary = substr($binary, 12);
        }

        return (string) inet_ntop($binary);
    }

    public static function isValid(string $ip): bool
    {
        return filter_var(trim($ip), FILTER_VALIDATE_IP) !== false;
    }

    public static function isIpv6(string $ip): bool
    {
        return filter_var(self::normalize($ip), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
    }

    public static function maxPrefixLength(string $ip): int
    {
        return self::isIpv6($ip) ? 128 : 32;
    }

    public static function formatCidr(string $ip, ?int $prefixSize = null): string
    {
        $canonical = self::normalize($ip);

        if ($prefixSize === null) {
            return $canonical;
        }

        $max = self::maxPrefixLength($canonical);

        if ($prefixSize < 0 || $prefixSize > $max) {
            throw new InvalidArgumentException(sprintf('Prefix size /%d is out of range for IP [%s] (0..%d).', $prefixSize, $canonical, $max));
        }

        return $canonical.'/'.$prefixSize;
    }

    /**
     * @param  list<string>  $cidrs
     */
    public static function matches(string $ip, array $cidrs): bool
    {
        $canonical = self::normalize($ip);

        if ($canonical === '' || $cidrs === []) {
            return false;
        }

        try {
            return IpUtils::checkIp($canonical, $cidrs);
        } catch (InvalidArgumentException) {
            foreach ($cidrs as $entry) {
                try {
                    if (IpUtils::checkIp($canonical, [$entry])) {
                        return true;
                    }
                } catch (InvalidArgumentException) {
                    continue;
                }
            }

            return false;
        }
    }

    /**
     * Resolve the real client IP, walking X-Forwarded-For right-to-left past configured trusted proxies.
     * Entries carrying ports (`2.2.2.2:5555`, `[2001:db8::1]:443`) are normalized, never skipped.
     */
    public static function fromRequest(?Request $request = null): string
    {
        $request ??= request();

        $ip = (string) $request->ip();
        $rawTrusted = config('filament-firewall.trusted_proxies', []);
        /** @var list<string> $trusted */
        $trusted = [];

        if (is_array($rawTrusted)) {
            foreach ($rawTrusted as $entry) {
                if (is_string($entry) && trim($entry) !== '') {
                    $trusted[] = trim($entry);
                }
            }
        }

        if ($trusted === [] || $ip === '' || ! self::matches($ip, $trusted)) {
            return self::normalize($ip);
        }

        $header = $request->header('X-Forwarded-For');

        if (! is_string($header) || trim($header) === '') {
            return self::normalize($ip);
        }

        // Mirror Symfony Request::normalizeAndFilterClientIps() so the result matches Laravel's
        // $request->ip() with the same trusted proxies (ports and IPv6 brackets are stripped first).
        $chain = array_map('trim', explode(',', $header));
        $chain[] = $ip;
        $firstTrusted = null;
        $untrusted = [];

        foreach ($chain as $entry) {
            $candidate = self::stripPort($entry);

            if ($candidate === '' || ! self::isValid($candidate)) {
                continue;
            }

            if (self::matches($candidate, $trusted)) {
                $firstTrusted ??= $candidate;

                continue;
            }

            $untrusted[] = $candidate;
        }

        if ($untrusted !== []) {
            return self::normalize($untrusted[count($untrusted) - 1]);
        }

        return self::normalize($firstTrusted ?? $ip);
    }

    /**
     * Strip an optional `:port` from IPv4 entries and `[...]:port` brackets from IPv6 entries
     * (allowed in Forwarded and seen in X-Forwarded-For from some proxies / load balancers).
     */
    public static function stripPort(string $entry): string
    {
        $entry = trim($entry);

        if (str_contains($entry, '.')) {
            $colon = strpos($entry, ':');

            // Same rule as Symfony: a colon after position 0 in a dotted entry is a port separator.
            return $colon !== false && $colon > 0 ? substr($entry, 0, $colon) : $entry;
        }

        if (str_starts_with($entry, '[')) {
            $close = strpos($entry, ']', 1);

            return $close === false ? '' : substr($entry, 1, $close - 1);
        }

        return $entry;
    }
}
