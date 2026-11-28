<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Enums;

enum RuleAction: string
{
    case Allow = 'allow';
    case Deny = 'deny';

    public function label(): string
    {
        return match ($this) {
            self::Allow => 'Allow',
            self::Deny => 'Deny',
        };
    }

    public function color(): string
    {
        return match ($this) {
            self::Allow => 'success',
            self::Deny => 'danger',
        };
    }
}
