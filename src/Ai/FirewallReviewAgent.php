<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Ai;

use Illuminate\Contracts\JsonSchema\JsonSchema;
use Laravel\Ai\Contracts\Agent;
use Laravel\Ai\Contracts\HasStructuredOutput;
use Laravel\Ai\Promptable;
use SolutionForest\FilamentFirewall\Enums\AiVerdict;

/**
 * laravel/ai agent used for every firewall AI review (traffic and appeals). Fake it in tests with
 * `FirewallReviewAgent::fake([...])`.
 */
final class FirewallReviewAgent implements Agent, HasStructuredOutput
{
    use Promptable;

    public function __construct(
        private readonly string $instructions = '',
    ) {}

    public function instructions(): string
    {
        return $this->instructions;
    }

    /**
     * @return array<string, mixed>
     */
    public function schema(JsonSchema $schema): array
    {
        return [
            'results' => $schema->array()->items($schema->object([
                'id' => $schema->string()->required(),
                'verdict' => $schema->string()->enum(array_map(static fn (AiVerdict $verdict): string => $verdict->value, AiVerdict::cases()))->required(),
                'confidence' => $schema->integer()->min(0)->max(100)->required(),
                'summary' => $schema->string()->required(),
                'evidence' => $schema->array()->items($schema->string())->required(),
            ])->withoutAdditionalProperties())->required(),
        ];
    }
}
