<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;

/**
 * Append-only record of blocked firewall requests for visibility and audit.
 *
 * @property int $id
 * @property string|null $scope
 * @property string $ip
 * @property string $reason
 * @property string $method
 * @property string $path
 * @property string|null $user_agent
 * @property int $status_code
 * @property Carbon|null $created_at
 */
final class FirewallEvent extends Model
{
    public const null UPDATED_AT = null;

    public const string REASON_DENY_RULE = 'deny_rule';

    public const string REASON_NOT_ALLOWLISTED = 'not_allowlisted';

    public const string REASON_PROBE = 'probe';

    public const string REASON_AUTO_BAN = 'auto_ban';

    public const string REASON_RATE_LIMIT = 'rate_limit';

    public const string REASON_LOGIN_LOCKOUT = 'login_lockout';

    protected $table = 'filament_firewall_events';

    /** @var list<string> */
    protected $fillable = [
        'scope',
        'ip',
        'reason',
        'method',
        'path',
        'user_agent',
        'status_code',
        'created_at',
    ];

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'status_code' => 'integer',
            'created_at' => 'datetime',
        ];
    }
}
