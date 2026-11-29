<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Ai;

use SolutionForest\FilamentFirewall\Data\AiVerdictResult;
use SolutionForest\FilamentFirewall\Enums\AiVerdict;

/**
 * Combines the votes of several models into one verdict per subject.
 *
 * - Quorum (auto-ban allowed): at least `$minAgree` models vote `malicious` with confidence >= `$minConfidence`.
 *   The combined verdict is then `malicious` with the average confidence of those votes.
 * - Otherwise the most common verdict wins (a tie gives `unsure`), and auto-ban is never allowed, however
 *   confident a single model was.
 */
final class AiConsensus
{
    /**
     * @param  array<string, list<AiVerdictResult>>  $votesByModel  Parsed results per model label (only models that answered).
     * @param  list<string>  $ids  Subject ids in the batch.
     * @return list<AiVerdictResult>
     */
    public static function combine(array $votesByModel, array $ids, int $panelSize, int $minAgree, int $minConfidence): array
    {
        $combined = [];

        foreach ($ids as $id) {
            /** @var list<array{model: string, result: AiVerdictResult}> $votes */
            $votes = [];

            foreach ($votesByModel as $model => $results) {
                foreach ($results as $result) {
                    if ($result->id === $id) {
                        $votes[] = ['model' => $model, 'result' => $result];
                    }
                }
            }

            if ($votes !== []) {
                $combined[] = self::combineOne($id, $votes, $panelSize, $minAgree, $minConfidence);
            }
        }

        return $combined;
    }

    /**
     * @param  non-empty-list<array{model: string, result: AiVerdictResult}>  $votes
     */
    private static function combineOne(string $id, array $votes, int $panelSize, int $minAgree, int $minConfidence): AiVerdictResult
    {
        $strong = array_values(array_filter(
            $votes,
            static fn (array $vote): bool => $vote['result']->verdict === AiVerdict::Malicious && $vote['result']->confidence >= $minConfidence,
        ));

        $quorum = count($strong) >= max(1, $minAgree);

        if ($quorum) {
            $verdict = AiVerdict::Malicious;
            $backing = $strong;
        } else {
            $counts = [];

            foreach ($votes as $vote) {
                $counts[$vote['result']->verdict->value] = ($counts[$vote['result']->verdict->value] ?? 0) + 1;
            }

            arsort($counts);
            $top = array_key_first($counts);
            $ranked = array_values($counts);
            $isTie = isset($ranked[1]) && $ranked[0] === $ranked[1];
            $verdict = $isTie ? AiVerdict::Unsure : AiVerdict::from((string) $top);
            $matching = array_values(array_filter($votes, static fn (array $vote): bool => $vote['result']->verdict === $verdict));
            $backing = $matching !== [] ? $matching : $votes;
        }

        usort($backing, static fn (array $a, array $b): int => $b['result']->confidence <=> $a['result']->confidence);

        $confidences = array_map(static fn (array $vote): int => $vote['result']->confidence, $backing);
        $evidence = [];

        foreach ($backing as $vote) {
            foreach ($vote['result']->evidence as $line) {
                if (! in_array($line, $evidence, true) && count($evidence) < AiResponseParser::MAX_EVIDENCE) {
                    $evidence[] = $line;
                }
            }
        }

        return new AiVerdictResult(
            id: $id,
            verdict: $verdict,
            confidence: (int) round(array_sum($confidences) / count($confidences)),
            summary: $backing[0]['result']->summary,
            evidence: $evidence,
            votes: array_map(static fn (array $vote): array => [
                'model' => mb_substr($vote['model'], 0, 120),
                'verdict' => $vote['result']->verdict->value,
                'confidence' => $vote['result']->confidence,
                'summary' => $vote['result']->summary,
            ], $votes),
            quorum: $quorum,
            panelSize: $panelSize,
        );
    }
}
