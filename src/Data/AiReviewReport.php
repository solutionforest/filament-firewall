<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Data;

/**
 * Outcome of one AI review run.
 */
final readonly class AiReviewReport
{
    /**
     * @param  list<string>  $errors
     */
    public function __construct(
        public int $candidates = 0,
        public int $reviewed = 0,
        public int $autoBanned = 0,
        public int $awaitingApproval = 0,
        public int $calls = 0,
        public bool $budgetExhausted = false,
        public array $errors = [],
    ) {}
}
