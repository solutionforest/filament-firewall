<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Ai;

use SolutionForest\FilamentFirewall\Data\AiVerdictResult;
use SolutionForest\FilamentFirewall\Enums\AiVerdict;

/**
 * Strictly validates model output. The model sees attacker-controlled data, so its answer is treated as
 * untrusted too: unknown ids, invalid verdicts and malformed entries are dropped, numbers are clamped and
 * text is bounded and stripped of control characters.
 */
final class AiResponseParser
{
    public const int MAX_EVIDENCE = 5;

    /**
     * JSON Schema for the expected answer (compatible with OpenAI strict structured outputs).
     *
     * @return array<string, mixed>
     */
    public static function schema(): array
    {
        return [
            'type' => 'object',
            'additionalProperties' => false,
            'required' => ['results'],
            'properties' => [
                'results' => [
                    'type' => 'array',
                    'items' => [
                        'type' => 'object',
                        'additionalProperties' => false,
                        'required' => ['id', 'verdict', 'confidence', 'summary', 'evidence'],
                        'properties' => [
                            'id' => ['type' => 'string'],
                            'verdict' => ['type' => 'string', 'enum' => array_map(static fn (AiVerdict $verdict): string => $verdict->value, AiVerdict::cases())],
                            'confidence' => ['type' => 'integer'],
                            'summary' => ['type' => 'string'],
                            'evidence' => ['type' => 'array', 'items' => ['type' => 'string']],
                        ],
                    ],
                ],
            ],
        ];
    }

    /**
     * @param  list<string>  $knownIds  Subject ids that were sent in this batch.
     * @return list<AiVerdictResult>
     *
     * @throws AiException When the answer contains no parseable JSON object.
     */
    public function parse(string $raw, array $knownIds): array
    {
        $decoded = $this->decode($raw);
        $results = $decoded['results'] ?? null;

        if (! is_array($results)) {
            throw new AiException('AI answer has no `results` array.');
        }

        $known = array_flip($knownIds);
        $parsed = [];

        foreach ($results as $item) {
            if (! is_array($item)) {
                continue;
            }

            $id = $item['id'] ?? null;
            $verdict = is_string($item['verdict'] ?? null) ? AiVerdict::tryFrom(strtolower(trim($item['verdict']))) : null;
            $summary = is_string($item['summary'] ?? null) ? $this->clean($item['summary'], 500) : '';
            $confidence = $item['confidence'] ?? null;

            if (! is_string($id) || ! isset($known[$id]) || isset($parsed[$id]) || $verdict === null || $summary === '' || ! is_numeric($confidence)) {
                continue;
            }

            $evidence = [];

            if (is_array($item['evidence'] ?? null)) {
                foreach ($item['evidence'] as $line) {
                    if (is_string($line) && ($clean = $this->clean($line, 300)) !== '') {
                        $evidence[] = $clean;
                    }

                    if (count($evidence) >= self::MAX_EVIDENCE) {
                        break;
                    }
                }
            }

            $parsed[$id] = new AiVerdictResult(
                id: $id,
                verdict: $verdict,
                confidence: max(0, min(100, (int) round((float) $confidence))),
                summary: $summary,
                evidence: $evidence,
            );
        }

        return array_values($parsed);
    }

    /**
     * @return array<array-key, mixed>
     */
    private function decode(string $raw): array
    {
        $text = trim($raw);
        $decoded = json_decode($text, true);

        if (! is_array($decoded)) {
            // Tolerate prose or ```json fences around the object (common with local models and CLIs).
            $start = strpos($text, '{');
            $end = strrpos($text, '}');

            if ($start !== false && $end !== false && $end > $start) {
                $decoded = json_decode(substr($text, $start, $end - $start + 1), true);
            }
        }

        if (! is_array($decoded)) {
            throw new AiException('AI answer is not valid JSON.');
        }

        return $decoded;
    }

    private function clean(string $value, int $max): string
    {
        $value = (string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $value);

        return mb_substr(trim((string) preg_replace('/\s+/u', ' ', $value)), 0, $max);
    }
}
