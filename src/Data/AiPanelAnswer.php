<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Data;

/**
 * Combined answer of an AI panel (one or more models) for one batch.
 */
final readonly class AiPanelAnswer
{
    /**
     * @param  list<AiVerdictResult>  $results
     * @param  list<string>  $errors
     */
    public function __construct(
        public array $results = [],
        public int $calls = 0,
        public int $answered = 0,
        public bool $budgetExhausted = false,
        public array $errors = [],
    ) {}
}
