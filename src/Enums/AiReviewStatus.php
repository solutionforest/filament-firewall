<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Enums;

enum AiReviewStatus: string
{
    /** Waiting for an admin decision. */
    case Pending = 'pending';

    /** The AI issued a temporary ban on its own (auto_ban.mode = auto); an admin can confirm it or unblock. */
    case AutoBanned = 'auto_banned';

    /** The AI recommends a ban (auto_ban.mode = approve); nothing is blocked until an admin approves it. */
    case AwaitingApproval = 'awaiting_approval';

    /** An admin confirmed the verdict and banned the subject. */
    case Banned = 'banned';

    /** An admin allowlisted / unbanned the subject. */
    case Allowed = 'allowed';

    /** An admin dismissed the review without acting. */
    case Dismissed = 'dismissed';

    /** An admin rejected a visitor's unblock appeal (the subject stays blocked). */
    case Rejected = 'rejected';

    /** An admin lifted the ban without allowlisting the subject. */
    case Unblocked = 'unblocked';

    /**
     * Statuses that still need a human decision.
     *
     * @return list<self>
     */
    public static function needsReview(): array
    {
        return [self::Pending, self::AwaitingApproval, self::AutoBanned];
    }

    public function label(): string
    {
        return match ($this) {
            self::Pending => 'Pending',
            self::AutoBanned => 'Auto-banned (unconfirmed)',
            self::AwaitingApproval => 'Awaiting ban approval',
            self::Banned => 'Banned',
            self::Allowed => 'Allowed',
            self::Dismissed => 'Dismissed',
            self::Rejected => 'Rejected',
            self::Unblocked => 'Unblocked',
        };
    }

    public function color(): string
    {
        return match ($this) {
            self::Pending, self::AwaitingApproval => 'warning',
            self::AutoBanned, self::Banned => 'danger',
            self::Allowed, self::Unblocked => 'success',
            self::Dismissed, self::Rejected => 'gray',
        };
    }
}
