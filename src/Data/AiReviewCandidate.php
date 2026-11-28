<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Data;

use Illuminate\Support\Carbon;

/**
 * A subject (IPv4 address or IPv6 network) with enough recent blocked traffic to be sent for AI review.
 */
final readonly class AiReviewCandidate
{
    /**
     * @param  array<string, mixed>  $payload  Privacy-filtered facts sent to the model (no raw IP when hashing).
     */
    public function __construct(
        public ?string $scope,
        public string $subject,
        public string $ip,
        public int $eventCount,
        public ?Carbon $firstSeenAt,
        public ?Carbon $lastSeenAt,
        public array $payload,
    ) {}
}
