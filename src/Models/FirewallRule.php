<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\SoftDeletes;
use Illuminate\Support\Carbon;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Services\RuleRepository;
use SolutionForest\FilamentFirewall\Support\IpAddress;

/**
 * @property int $id
 * @property string|null $scope
 * @property string $ip
 * @property int|null $prefix_size
 * @property RuleAction $action
 * @property string $source
 * @property string|null $reason
 * @property Carbon|null $expires_at
 * @property int|null $created_by
 * @property Carbon|null $created_at
 * @property Carbon|null $updated_at
 * @property Carbon|null $deleted_at
 */
final class FirewallRule extends Model
{
    use SoftDeletes;

    public const string SOURCE_MANUAL = 'manual';

    public const string SOURCE_AUTO_BAN = 'auto_ban';

    public const string SOURCE_LOGINGUARD = 'loginguard';

    protected $table = 'filament_firewall_rules';

    /** @var array<string, mixed> */
    protected $attributes = [
        'action' => 'deny',
        'source' => self::SOURCE_MANUAL,
    ];

    /** @var list<string> */
    protected $fillable = [
        'scope',
        'ip',
        'prefix_size',
        'action',
        'source',
        'reason',
        'expires_at',
        'created_by',
    ];

    protected static function booted(): void
    {
        self::saving(static function (self $rule): void {
            $rule->ip = IpAddress::normalize($rule->ip);
        });

        $invalidate = static function (self $rule): void {
            app(RuleRepository::class)->invalidate($rule->scope);
        };

        self::saved($invalidate);
        self::deleted($invalidate);
        self::restored($invalidate);
    }

    /**
     * @return array<string, mixed>
     */
    protected function casts(): array
    {
        return [
            'prefix_size' => 'integer',
            'action' => RuleAction::class,
            'expires_at' => 'datetime',
            'created_by' => 'integer',
        ];
    }

    /**
     * @param  Builder<self>  $query
     * @return Builder<self>
     */
    public function scopeActive(Builder $query): Builder
    {
        return $query->where(static function (Builder $inner): void {
            $inner->whereNull('expires_at')
                ->orWhere('expires_at', '>', now());
        });
    }

    public function cidr(): string
    {
        return IpAddress::formatCidr($this->ip, $this->prefix_size);
    }

    /**
     * Human-readable CIDR that never throws (e.g. for a hand-edited row with an out-of-range prefix).
     */
    public function displayCidr(): string
    {
        try {
            return $this->cidr();
        } catch (\InvalidArgumentException) {
            return $this->prefix_size === null
                ? $this->ip
                : sprintf('%s/%d (invalid prefix)', $this->ip, $this->prefix_size);
        }
    }

    public function isExpired(): bool
    {
        return $this->expires_at instanceof Carbon && $this->expires_at->isPast();
    }
}
