<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Services;

use SolutionForest\FilamentFirewall\Enums\AiReviewStatus;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\FilamentFirewall;
use SolutionForest\FilamentFirewall\Models\FirewallAiReview;
use SolutionForest\FilamentFirewall\Models\FirewallRule;

/**
 * Admin decisions on AI reviews and appeals. These are the only paths that allow or unban a subject:
 * the AI itself can at most issue a temporary ban.
 */
final readonly class AiReviewDecisions
{
    public function __construct(
        private FilamentFirewall $firewall,
    ) {}

    /**
     * Whether banning this review's subject would lock out the admin's current request.
     */
    public function wouldLockOut(FirewallAiReview $review): bool
    {
        [$ip, $prefix] = $this->ruleShape($review);

        return $this->firewall->wouldLockOutCurrentRequest($ip, $prefix, $review->scope);
    }

    /**
     * Permanent manual Deny rule for the subject (IPv4 address or IPv6 network).
     */
    public function ban(FirewallAiReview $review, ?int $actorId = null): void
    {
        [$ip, $prefix] = $this->ruleShape($review);

        $exists = FirewallRule::query()
            ->active()
            ->where('ip', $ip)
            ->where('prefix_size', $prefix)
            ->where('scope', $review->scope)
            ->where('action', RuleAction::Deny->value)
            ->where('source', FirewallRule::SOURCE_MANUAL)
            ->exists();

        if (! $exists) {
            FirewallRule::query()->create([
                'scope' => $review->scope,
                'ip' => $ip,
                'prefix_size' => $prefix,
                'action' => RuleAction::Deny,
                'source' => FirewallRule::SOURCE_MANUAL,
                'reason' => mb_substr('Confirmed AI review: '.$review->summary, 0, 255),
                'created_by' => $actorId,
            ]);
        }

        $this->mark($review, AiReviewStatus::Banned, $actorId);
    }

    /**
     * Allow rule for the concrete IP plus removal of any temporary ban (AI, auto-ban, LoginGuard) on it.
     */
    public function allow(FirewallAiReview $review, ?int $actorId = null): void
    {
        $exists = FirewallRule::query()
            ->active()
            ->where('ip', $review->ip)
            ->whereNull('prefix_size')
            ->where('scope', $review->scope)
            ->where('action', RuleAction::Allow->value)
            ->exists();

        if (! $exists) {
            FirewallRule::query()->create([
                'scope' => $review->scope,
                'ip' => $review->ip,
                'action' => RuleAction::Allow,
                'source' => FirewallRule::SOURCE_MANUAL,
                'reason' => $review->kind === FirewallAiReview::KIND_APPEAL ? 'Approved unblock appeal' : 'Allowed from AI review',
                'created_by' => $actorId,
            ]);
        }

        $this->firewall->unban($review->ip, $review->scope);
        $this->mark($review, AiReviewStatus::Allowed, $actorId);
    }

    public function dismiss(FirewallAiReview $review, ?int $actorId = null): void
    {
        $this->mark(
            $review,
            $review->kind === FirewallAiReview::KIND_APPEAL ? AiReviewStatus::Rejected : AiReviewStatus::Dismissed,
            $actorId,
        );
    }

    private function mark(FirewallAiReview $review, AiReviewStatus $status, ?int $actorId): void
    {
        $review->forceFill([
            'status' => $status,
            'reviewed_by' => $actorId,
            'reviewed_at' => now(),
        ])->save();
    }

    /**
     * @return array{0: string, 1: int|null}
     */
    private function ruleShape(FirewallAiReview $review): array
    {
        if (! str_contains($review->subject, '/')) {
            return [$review->subject, null];
        }

        [$network, $prefix] = explode('/', $review->subject, 2);

        return [$network, is_numeric($prefix) ? (int) $prefix : null];
    }
}
