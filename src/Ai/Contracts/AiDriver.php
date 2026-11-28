<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Ai\Contracts;

use SolutionForest\FilamentFirewall\Ai\AiException;

/**
 * A model backend for the AI review. Drivers only move text: the review service builds the prompt and
 * strictly validates whatever comes back, so a driver never needs to trust or interpret the model output.
 */
interface AiDriver
{
    /**
     * Send one system + user prompt and return the model's raw text answer (expected to contain JSON).
     *
     * @param  array<string, mixed>  $jsonSchema  JSON Schema the answer must follow (drivers may ignore it).
     *
     * @throws AiException On transport, authentication, timeout or empty-answer failures.
     */
    public function complete(string $system, string $prompt, array $jsonSchema): string;

    /**
     * Human-readable backend label stored with each review (e.g. `openai_compatible:gpt-4.1-mini`).
     */
    public function label(): string;
}
