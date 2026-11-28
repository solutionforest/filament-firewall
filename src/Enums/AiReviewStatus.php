<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Enums;

enum AiReviewStatus: string
{
    /** Waiting for an admin decision. */
    case Pending = 'pending';

    /** The AI issued a temporary ban on its own (ai.auto_ban); an admin may still allow the subject. */
    case AutoBanned = 'auto_banned';

    /** An admin confirmed the verdict and banned the subject. */
    case Banned = 'banned';

    /** An admin allowlisted / unbanned the subject. */
    case Allowed = 'allowed';

    /** An admin dismissed the review without acting. */
    case Dismissed = 'dismissed';

    public function label(): string
    {
        return match ($this) {
            self::Pending => 'Pending',
            self::AutoBanned => 'Auto-banned',
            self::Banned => 'Banned',
            self::Allowed => 'Allowed',
            self::Dismissed => 'Dismissed',
        };
    }
}
