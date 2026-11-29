<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Validator;
use SolutionForest\FilamentFirewall\FilamentFirewall;
use SolutionForest\FilamentFirewall\Services\AiReviewService;
use SolutionForest\FilamentFirewall\Support\AppealLink;
use SolutionForest\FilamentFirewall\Support\IpAddress;
use Throwable;

/**
 * Visitor unblock appeal form. Uses no session or cookies: access is controlled by a signed, short-lived link
 * bound to the visitor's IP (see AppealLink), a per-IP throttle, and a daily appeal limit.
 */
final class AppealController
{
    public function __invoke(Request $request, FilamentFirewall $firewall, AiReviewService $reviews): Response
    {
        abort_unless(AppealLink::enabled(), 404);

        $ip = IpAddress::fromRequest($request);
        $hash = $request->query('h');

        if (! $request->hasValidSignature() || ! is_string($hash) || $ip === '' || ! hash_equals((string) AppealLink::subjectHash($ip), $hash)) {
            return $this->render('expired', 403);
        }

        $throttleKey = 'filament-firewall:appeal:'.$hash;

        if (RateLimiter::tooManyAttempts($throttleKey, 20)) {
            return $this->render('refused', 429);
        }

        RateLimiter::hit($throttleKey, 600);

        $rawScope = $request->query('s');
        $scope = is_string($rawScope) && trim($rawScope) !== '' ? trim($rawScope) : null;

        if (! $firewall->withinBlocklist($ip, $scope)) {
            return $this->render('not_blocked');
        }

        if (! $request->isMethod('POST')) {
            return $this->render('form');
        }

        // Honeypot: bots fill every field. Pretend success so they learn nothing.
        if (filled($request->input('website'))) {
            return $this->render('thanks');
        }

        $rawMax = config('filament-firewall.ai.appeals.message_max_length', 1000);
        $maxLength = max(20, is_numeric($rawMax) ? (int) $rawMax : 1000);

        $validator = Validator::make($request->only(['message', 'contact']), [
            'message' => ['required', 'string', 'min:10', 'max:'.$maxLength],
            'contact' => ['nullable', 'string', 'email', 'max:255'],
        ]);

        if ($validator->fails()) {
            return $this->render('form', 422, [
                'errors' => $validator->errors()->all(),
                'old' => $request->only(['message', 'contact']),
            ]);
        }

        /** @var array{message: string, contact?: string|null} $data */
        $data = $validator->validated();
        $appeal = $reviews->submitAppeal($ip, $scope, $data['message'], $data['contact'] ?? null);

        if ($appeal === null) {
            return $this->render('refused', 429);
        }

        if ($appeal->model === null) {
            // Score after the response is sent so the visitor never waits on the AI; the scheduled
            // review picks up anything this misses.
            dispatch(static function (): void {
                try {
                    app(AiReviewService::class)->reviewPendingAppeals();
                } catch (Throwable) {
                    // Never surface AI failures to the visitor.
                }
            })->afterResponse();
        }

        return $this->render('thanks');
    }

    /**
     * @param  array<string, mixed>  $data
     */
    private function render(string $state, int $status = 200, array $data = []): Response
    {
        // Rendered by path so it does not depend on the view namespace being resolvable (e.g. by static analysis).
        $html = view()->file(dirname(__DIR__, 3).'/resources/views/appeal.blade.php', [...$data, 'state' => $state])->render();

        return new Response($html, $status, [
            'Content-Type' => 'text/html; charset=UTF-8',
            'Cache-Control' => 'no-store, private',
            'X-Robots-Tag' => 'noindex, nofollow',
        ]);
    }
}
