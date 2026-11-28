<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Events;

use Illuminate\Foundation\Events\Dispatchable;

final readonly class FirewallBlocked
{
    use Dispatchable;

    public function __construct(
        public string $ip,
        public string $reason,
        public string $method,
        public string $path,
        public int $statusCode,
        public ?string $scope = null,
    ) {}
}
