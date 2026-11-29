<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use SolutionForest\FilamentFirewall\Enums\AiReviewStatus;
use SolutionForest\FilamentFirewall\Enums\AiVerdict;

/**
 * AI verdict on a subject (IPv4 address or IPv6 network) awaiting, or carrying, an admin decision.
 *
 * @property int $id
 * @property string|null $scope
 * @property string $kind
 * @property string $subject
 * @property string $ip
 * @property AiVerdict $verdict
 * @property int $confidence
 * @property string $summary
 * @property list<string>|null $evidence
 * @property list<array{model: string, verdict: string, confidence: int, summary: string}>|null $votes
 * @property string|null $message
 * @property string|null $contact
 * @property string|null $model
 * @property int $event_count
 * @property Carbon|null $first_seen_at
 * @property Carbon|null $last_seen_at
 * @property AiReviewStatus $status
 * @property int|null $reviewed_by
 * @property Carbon|null $reviewed_at
 * @property Carbon|null $created_at
 * @property Carbon|null $updated_at
 */
final class FirewallAiReview extends Model
{
    /** Review of blocked traffic found by the scheduled job. */
    public const string KIND_TRAFFIC = 'traffic';

    /** Review of a visitor's unblock appeal. */
    public const string KIND_APPEAL = 'appeal';

    protected $table = 'filament_firewall_ai_reviews';

    /** @var array<string, mixed> */
    protected $attributes = [
        'kind' => self::KIND_TRAFFIC,
        'status' => 'pending',
        'event_count' => 0,
    ];

    /** @var list<string> */
    protected $fillable = [
        'scope',
        'kind',
        'subject',
        'ip',
        'verdict',
        'confidence',
        'summary',
        'evidence',
        'votes',
        'message',
        'contact',
        'model',
        'event_count',
        'first_seen_at',
        'last_seen_at',
        'status',
        'reviewed_by',
        'reviewed_at',
    ];

    /**
     * @return array<string, mixed>
     */
    protected function casts(): array
    {
        return [
            'verdict' => AiVerdict::class,
            'status' => AiReviewStatus::class,
            'confidence' => 'integer',
            'evidence' => 'array',
            'votes' => 'array',
            'event_count' => 'integer',
            'first_seen_at' => 'datetime',
            'last_seen_at' => 'datetime',
            'reviewed_by' => 'integer',
            'reviewed_at' => 'datetime',
        ];
    }

    /**
     * "2/3 agree" style label for consensus reviews, or null for single-model reviews.
     */
    public function agreementLabel(): ?string
    {
        if ($this->votes === null || count($this->votes) === 0) {
            return null;
        }

        $agree = count(array_filter($this->votes, fn (array $vote): bool => $vote['verdict'] === $this->verdict->value));

        return sprintf('%d/%d agree', $agree, count($this->votes));
    }

    /**
     * @param  Builder<self>  $query
     * @return Builder<self>
     */
    public function scopePending(Builder $query): Builder
    {
        return $query->where('status', AiReviewStatus::Pending->value);
    }

    /**
     * Reviews waiting for a human: pending, awaiting ban approval, or auto-banned but not yet confirmed.
     *
     * @param  Builder<self>  $query
     * @return Builder<self>
     */
    public function scopeNeedsReview(Builder $query): Builder
    {
        return $query->whereIn('status', array_map(static fn (AiReviewStatus $status): string => $status->value, AiReviewStatus::needsReview()));
    }
}
