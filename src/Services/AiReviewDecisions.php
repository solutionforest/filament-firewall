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
    /** Reason prefix of permanent Deny rules created from a review (lets unblock() find exactly those rules). */
    public const string PERMANENT_REASON_PREFIX = 'Confirmed AI review: ';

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
     * Ban the subject (IPv4 address or IPv6 network): a temporary ban for `$minutes`, or a permanent manual Deny
     * rule when `$minutes` is null. Used to approve an AI recommendation or to make an auto-ban permanent.
     */
    public function ban(FirewallAiReview $review, ?int $actorId = null, ?int $minutes = null): void
    {
        if ($minutes !== null) {
            $this->firewall->ban(
                ip: $review->ip,
                minutes: max(1, $minutes),
                reason: mb_substr('Approved AI review: '.$review->summary, 0, 255),
                source: FirewallRule::SOURCE_AI,
                scope: $review->scope,
            );

            $this->mark($review, AiReviewStatus::Banned, $actorId);

            return;
        }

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
                'reason' => mb_substr(self::PERMANENT_REASON_PREFIX.$review->summary, 0, 255),
                'created_by' => $actorId,
            ]);
        }

        $this->mark($review, AiReviewStatus::Banned, $actorId);
    }

    /**
     * Agree with an AI auto-ban and keep it as it is (temporary, expiring as configured).
     */
    public function confirm(FirewallAiReview $review, ?int $actorId = null): void
    {
        $this->mark($review, AiReviewStatus::Banned, $actorId);
    }

    /**
     * Lift the ban without allowlisting: removes temporary bans (AI, auto-ban, LoginGuard) and any permanent Deny
     * rule an admin created from this review. Other manual Deny rules are left alone.
     */
    public function unblock(FirewallAiReview $review, ?int $actorId = null): void
    {
        $this->firewall->unban($review->ip, $review->scope);

        [$ip, $prefix] = $this->ruleShape($review);

        FirewallRule::query()
            ->where('ip', $ip)
            ->where('prefix_size', $prefix)
            ->where('scope', $review->scope)
            ->where('action', RuleAction::Deny->value)
            ->where('source', FirewallRule::SOURCE_MANUAL)
            ->where('reason', 'like', self::PERMANENT_REASON_PREFIX.'%')
            ->get()
            ->each(static fn (FirewallRule $rule): ?bool => $rule->delete());

        $this->mark($review, AiReviewStatus::Unblocked, $actorId);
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
