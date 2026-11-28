<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Adds baseline HTTP security headers without clobbering existing CSP frame-ancestors
 * or X-Frame-Options headers (preserving embedded editor previews and custom CSP policies).
 */
final class SecurityHeaders
{
    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);

        if (! (bool) config('filament-firewall.headers.enabled', true)) {
            return $response;
        }

        $this->setIfMissing($response, 'X-Content-Type-Options', $this->headerConfig('x_content_type_options'));
        $this->setIfMissing($response, 'Referrer-Policy', $this->headerConfig('referrer_policy'));
        $this->setIfMissing($response, 'Permissions-Policy', $this->headerConfig('permissions_policy'));

        $csp = (string) $response->headers->get('Content-Security-Policy', '');

        if (! $response->headers->has('X-Frame-Options') && ! str_contains(strtolower($csp), 'frame-ancestors')) {
            $this->setIfMissing($response, 'X-Frame-Options', $this->headerConfig('x_frame_options'));
        }

        if ($request->isSecure()) {
            $this->setIfMissing($response, 'Strict-Transport-Security', $this->headerConfig('strict_transport_security'));
        }

        return $response;
    }

    private function setIfMissing(Response $response, string $header, ?string $value): void
    {
        if ($value === null || $response->headers->has($header)) {
            return;
        }

        $response->headers->set($header, $value);
    }

    private function headerConfig(string $key): ?string
    {
        $raw = config("filament-firewall.headers.{$key}");

        return is_string($raw) && trim($raw) !== '' ? trim($raw) : null;
    }
}
