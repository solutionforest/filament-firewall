<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Data;

final readonly class FirewallDecision
{
    public function __construct(
        public bool $allowed,
        public ?string $reason = null,
        public int $statusCode = 200,
        public ?string $scope = null,
    ) {}

    public static function allow(?string $reason = null): self
    {
        return new self(allowed: true, reason: $reason, statusCode: 200);
    }

    public static function block(string $reason, int $statusCode = 403, ?string $scope = null): self
    {
        return new self(allowed: false, reason: $reason, statusCode: $statusCode, scope: $scope);
    }
}
