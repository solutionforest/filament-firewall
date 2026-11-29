<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Ai;

use SolutionForest\FilamentFirewall\Ai\Contracts\AiDriver;

/**
 * The model(s) asked for each review: one driver normally, or several voting models in consensus mode.
 */
final readonly class AiPanel
{
    /**
     * @param  non-empty-list<AiDriver>  $members
     * @param  int  $minAgree  Malicious votes (each at or above the auto-ban confidence) required to auto-ban.
     */
    public function __construct(
        public array $members,
        public int $minAgree = 1,
    ) {}

    public static function single(AiDriver $driver): self
    {
        return new self([$driver]);
    }

    public function isConsensus(): bool
    {
        return count($this->members) > 1;
    }

    public function label(): string
    {
        if (! $this->isConsensus()) {
            return $this->members[0]->label();
        }

        $labels = array_map(static fn (AiDriver $driver): string => $driver->label(), $this->members);

        return sprintf('consensus(%d/%d): %s', $this->minAgree, count($this->members), implode(', ', $labels));
    }
}
