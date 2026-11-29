<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Data;

use SolutionForest\FilamentFirewall\Enums\AiVerdict;

/**
 * One validated verdict returned by the AI model for one subject of a review batch.
 */
final readonly class AiVerdictResult
{
    /**
     * @param  list<string>  $evidence
     */
    public function __construct(
        public string $id,
        public AiVerdict $verdict,
        public int $confidence,
        public string $summary,
        public array $evidence = [],
    ) {}
}
