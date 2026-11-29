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
     * @param  list<array{model: string, verdict: string, confidence: int, summary: string}>  $votes  Per-model votes (consensus mode only).
     * @param  bool  $quorum  Whether enough models agreed for an auto-ban (always true for a single model).
     */
    public function __construct(
        public string $id,
        public AiVerdict $verdict,
        public int $confidence,
        public string $summary,
        public array $evidence = [],
        public array $votes = [],
        public bool $quorum = true,
        public int $panelSize = 1,
    ) {}
}
