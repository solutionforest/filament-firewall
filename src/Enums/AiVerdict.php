<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Enums;

enum AiVerdict: string
{
    case Malicious = 'malicious';
    case Benign = 'benign';
    case Unsure = 'unsure';

    public function label(): string
    {
        return match ($this) {
            self::Malicious => 'Malicious',
            self::Benign => 'Benign',
            self::Unsure => 'Unsure',
        };
    }

    public function color(): string
    {
        return match ($this) {
            self::Malicious => 'danger',
            self::Benign => 'success',
            self::Unsure => 'warning',
        };
    }
}
