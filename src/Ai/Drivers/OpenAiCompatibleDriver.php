<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Ai\Drivers;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;
use SolutionForest\FilamentFirewall\Ai\AiException;
use SolutionForest\FilamentFirewall\Ai\Contracts\AiDriver;

/**
 * Calls any OpenAI-compatible `POST {base_url}/chat/completions` endpoint (OpenAI, xAI, OpenRouter, LiteLLM,
 * Cloudflare AI Gateway, Ollama, LM Studio, vLLM, ...). No SDK dependency: Laravel's HTTP client only.
 */
final readonly class OpenAiCompatibleDriver implements AiDriver
{
    /**
     * @param  array<string, string>  $headers
     */
    public function __construct(
        private string $baseUrl,
        private ?string $apiKey,
        private string $model,
        private string $responseFormat = 'json_schema',
        private int $timeout = 60,
        private array $headers = [],
    ) {}

    /**
     * @param  array<array-key, mixed>  $config
     */
    public static function fromConfig(array $config): self
    {
        $string = static fn (string $key, string $default = ''): string => isset($config[$key]) && is_string($config[$key]) && trim($config[$key]) !== ''
            ? trim($config[$key])
            : $default;

        $headers = [];

        if (isset($config['headers']) && is_array($config['headers'])) {
            foreach ($config['headers'] as $name => $value) {
                if (is_string($name) && (is_string($value) || is_numeric($value))) {
                    $headers[$name] = (string) $value;
                }
            }
        }

        $model = $string('model');

        if ($model === '') {
            throw new AiException('The AI connection has no `model` configured.');
        }

        $timeout = $config['timeout'] ?? 60;

        return new self(
            baseUrl: rtrim($string('base_url', 'https://api.openai.com/v1'), '/'),
            apiKey: $string('api_key') !== '' ? $string('api_key') : null,
            model: $model,
            responseFormat: $string('response_format', 'json_schema'),
            timeout: max(1, is_numeric($timeout) ? (int) $timeout : 60),
            headers: $headers,
        );
    }

    public function complete(string $system, string $prompt, array $jsonSchema): string
    {
        $payload = [
            'model' => $this->model,
            'temperature' => 0,
            'messages' => [
                ['role' => 'system', 'content' => $system],
                ['role' => 'user', 'content' => $prompt],
            ],
        ];

        if ($this->responseFormat === 'json_schema') {
            $payload['response_format'] = [
                'type' => 'json_schema',
                'json_schema' => ['name' => 'firewall_review', 'strict' => true, 'schema' => $jsonSchema],
            ];
        } elseif ($this->responseFormat === 'json_object') {
            $payload['response_format'] = ['type' => 'json_object'];
        }

        $request = Http::acceptJson()
            ->asJson()
            ->timeout($this->timeout)
            ->withHeaders($this->headers);

        if ($this->apiKey !== null) {
            $request = $request->withToken($this->apiKey);
        }

        try {
            $response = $request->post($this->baseUrl.'/chat/completions', $payload);
        } catch (ConnectionException $exception) {
            throw new AiException('AI endpoint unreachable: '.$exception->getMessage(), previous: $exception);
        }

        if ($response->failed()) {
            // Never echo the request (it carries the API key header); the provider's error message is enough.
            $message = $response->json('error.message');

            throw new AiException(sprintf(
                'AI endpoint returned HTTP %d%s',
                $response->status(),
                is_string($message) && $message !== '' ? ': '.mb_substr($message, 0, 300) : '',
            ));
        }

        $content = $response->json('choices.0.message.content');

        if (! is_string($content) || trim($content) === '') {
            throw new AiException('AI endpoint returned an empty answer.');
        }

        return $content;
    }

    public function label(): string
    {
        return 'openai_compatible:'.$this->model;
    }
}
