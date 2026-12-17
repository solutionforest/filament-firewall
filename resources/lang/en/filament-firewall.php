<?php

declare(strict_types=1);

return [
    'rules' => [
        'navigation_label' => 'Firewall Rules',
        'label' => 'Firewall Rule',
        'plural_label' => 'Firewall Rules',
    ],
    'events' => [
        'navigation_label' => 'Blocked Requests',
    ],
    'ai_reviews' => [
        'navigation_label' => 'AI Review',
    ],
    'scope' => [
        'label' => 'Applies to',
        'global' => 'Everywhere (global)',
    ],

    'form' => [
        'field' => [
            'ip' => 'IP Address (IPv4 or IPv6)',
            'prefix_size' => 'CIDR Prefix Size',
            'action' => 'Action',
            'reason' => 'Reason / Notes',
            'expires_at' => 'Expires At',
        ],
    ],
    'table' => [
        'column' => [
            'ip' => 'IP / CIDR',
            'action' => 'Action',
            'source' => 'Source',
            'reason' => 'Reason',
            'expires_at' => 'Expires',
            'created_at' => 'Created',
        ],
    ],
    'action' => [
        'fillMyIp' => 'Fill my IP',
    ],
    'authorization' => [
        'manage_not_configured' => 'Read-only: managing firewall rules is disabled until you configure authorizeManageUsing() on the plugin or the filament-firewall.authorization.manage Gate ability.',
    ],
    'validation' => [
        'self_lockout' => 'This deny rule matches your current IP address and would lock you out.',
        'self_lockout_allow' => 'This Allow rule admits your current IP address to this Allowlist-protected panel; changing or removing it would lock you out.',
    ],
    'notification' => [
        'self_lockout_title' => 'Refused self-lockout',
    ],
];
