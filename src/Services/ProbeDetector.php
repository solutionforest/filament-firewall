<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Services;

use Illuminate\Http\Request;
use Illuminate\Support\Str;

/**
 * Pure in-memory scanner & attack probe detector (0 DB queries, 0 I/O).
 */
final class ProbeDetector
{
    public function isProbe(Request $request): bool
    {
        if (! (bool) config('filament-firewall.probes.enabled', true)) {
            return false;
        }

        // Only the decoded path is inspected: query strings legitimately carry `../` (search terms,
        // relative links, return URLs), so matching them caused false strikes and auto-bans.
        $decodedPath = strtolower(rawurldecode($request->getPathInfo()));

        // Detect path traversal attempts (../ or ..\) and NUL bytes, even in encoded form.
        if (str_contains($decodedPath, '../') || str_contains($decodedPath, '..\\') || str_contains($decodedPath, "\0")) {
            return true;
        }

        $path = ltrim($decodedPath, '/');

        if ($path === '') {
            return false;
        }

        foreach ($this->patterns() as $pattern) {
            $normalizedPattern = ltrim(strtolower($pattern), '/');

            if ($normalizedPattern === '') {
                continue;
            }

            if (Str::is($normalizedPattern, $path)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return list<string>
     */
    private function patterns(): array
    {
        $default = config('filament-firewall.probes.patterns', []);
        $extra = config('filament-firewall.probes.extra_patterns', []);

        /** @var list<string> $patterns */
        $patterns = [];

        foreach ([is_array($default) ? $default : [], is_array($extra) ? $extra : []] as $source) {
            foreach ($source as $entry) {
                if (is_string($entry) && trim($entry) !== '') {
                    $patterns[] = trim($entry);
                }
            }
        }

        return $patterns;
    }
}
