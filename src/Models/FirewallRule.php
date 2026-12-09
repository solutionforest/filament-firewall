<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\SoftDeletes;
use Illuminate\Support\Carbon;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Services\AutoBanService;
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

    /** Temporary bans issued programmatically via FilamentFirewall::ban() / the API. */
    public const string SOURCE_BAN = 'ban';

    /** Temporary bans issued by the optional AI review (`filament-firewall.ai.auto_ban`). */
    public const string SOURCE_AI = 'ai';

    /** Rules imported from the v4.x `firewall_ips` table by the upgrade migration. */
    public const string SOURCE_V4_IMPORT = 'v4_import';

    /** Fleet rules pulled from a ForestFirewall Control Plane by the optional connector. */
    public const string SOURCE_FOREST_FIREWALL = 'forest_firewall';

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

        // Temporary bans are enforced via per-IP cache keys, not the compiled rule list: keep their keys in sync
        // and skip the (costly under attack) compiled-list invalidation when only ban rows change.
        self::saved(static function (self $rule): void {
            $autoBan = app(AutoBanService::class);
            $isBan = $rule->isCacheBan();
            $wasBan = $rule->getOriginal() === []
                ? $isBan
                : $autoBan->isCacheBan(
                    $rule->getOriginal('source'),
                    $rule->getOriginal('action'),
                    $rule->getOriginal('ip'),
                    is_numeric($rule->getOriginal('prefix_size')) ? (int) $rule->getOriginal('prefix_size') : null,
                );

            if ($isBan || $wasBan) {
                $autoBan->syncRule($rule);
            }

            if (! $isBan || ! $wasBan) {
                app(RuleRepository::class)->invalidate($rule->scope);
            }
        });

        self::deleted(static function (self $rule): void {
            if ($rule->isCacheBan()) {
                app(AutoBanService::class)->syncRule($rule, deleted: true);

                return;
            }

            app(RuleRepository::class)->invalidate($rule->scope);
        });

        self::restored(static function (self $rule): void {
            if (! $rule->isCacheBan()) {
                app(RuleRepository::class)->invalidate($rule->scope);
            }
        });
    }

    /**
     * @return list<string> Sources of temporary bans (enforced via cache keys and removable by unban()).
     */
    public static function banSources(): array
    {
        return [self::SOURCE_AUTO_BAN, self::SOURCE_LOGINGUARD, self::SOURCE_BAN, self::SOURCE_AI];
    }

    public function isCacheBan(): bool
    {
        return app(AutoBanService::class)->isCacheBan($this->source, $this->action, $this->ip, $this->prefix_size);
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
