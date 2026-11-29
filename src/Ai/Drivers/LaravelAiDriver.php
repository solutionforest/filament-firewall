<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Ai\Drivers;

use SolutionForest\FilamentFirewall\Ai\AiException;
use SolutionForest\FilamentFirewall\Ai\Contracts\AiDriver;
use SolutionForest\FilamentFirewall\Ai\FirewallReviewAgent;
use Throwable;

/**
 * Default driver: sends the review through laravel/ai, so every provider configured in `config/ai.php` works
 * (OpenAI, Anthropic, Gemini, xAI, OpenRouter, Groq, DeepSeek, Mistral, Azure, Bedrock, Ollama, and any
 * OpenAI-compatible gateway via the `openai-compatible` provider).
 */
final readonly class LaravelAiDriver implements AiDriver
{
    public function __construct(
        private ?string $provider = null,
        private ?string $model = null,
        private int $timeout = 60,
    ) {}

    /**
     * @param  array<array-key, mixed>  $config
     */
    public static function fromConfig(array $config): self
    {
        $string = static fn (string $key): ?string => isset($config[$key]) && is_string($config[$key]) && trim($config[$key]) !== ''
            ? trim($config[$key])
            : null;
        $timeout = $config['timeout'] ?? 60;

        return new self(
            provider: $string('provider'),
            model: $string('model'),
            timeout: max(1, is_numeric($timeout) ? (int) $timeout : 60),
        );
    }

    public function complete(string $system, string $prompt, array $jsonSchema): string
    {
        try {
            $response = (new FirewallReviewAgent($system))->prompt(
                $prompt,
                provider: $this->provider,
                model: $this->model,
                timeout: $this->timeout,
            );
        } catch (Throwable $exception) {
            throw new AiException('AI provider request failed: '.mb_substr($exception->getMessage(), 0, 300), previous: $exception);
        }

        $structured = $response->toArray();

        if ($structured === []) {
            throw new AiException('AI provider returned an empty answer.');
        }

        // Re-encoded and strictly validated by AiResponseParser like any other driver's answer.
        return (string) json_encode($structured, JSON_INVALID_UTF8_SUBSTITUTE);
    }

    public function label(): string
    {
        $provider = $this->provider ?? config('ai.default');
        $provider = is_string($provider) ? $provider : 'default';

        return 'laravel_ai:'.$provider.($this->model !== null ? ':'.$this->model : '');
    }
}
