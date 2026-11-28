<?php

declare(strict_types=1);

return [
    /*
    |--------------------------------------------------------------------------
    | Master switch
    |--------------------------------------------------------------------------
    */
    'enabled' => (bool) env('FILAMENT_FIREWALL_ENABLED', true),

    /*
    |--------------------------------------------------------------------------
    | Cache store & key prefix (Octane-safe, zero DB queries on hot path)
    |--------------------------------------------------------------------------
    */
    'cache' => [
        // Null uses the application's default cache store (use Redis/Valkey in multi-instance setups).
        'store' => env('FILAMENT_FIREWALL_CACHE_STORE'),
        'prefix' => 'filament_firewall',
        'rules_ttl_seconds' => 300,
    ],

    /*
    |--------------------------------------------------------------------------
    | Proxy-aware IP resolution
    |--------------------------------------------------------------------------
    | IPs / CIDR ranges of trusted proxies/CDNs. When the immediate request IP
    | matches one of these, X-Forwarded-For is walked right-to-left past trusted
    | hops to extract the real client IP. Leave empty when Laravel's TrustProxies
    | already rewrites request()->ip().
    */
    'trusted_proxies' => [],

    /*
    |--------------------------------------------------------------------------
    | Bypass lists (never blocked or auto-banned)
    |--------------------------------------------------------------------------
    */
    'bypass' => [
        // WARNING: if a reverse proxy runs on the same host (nginx, Caddy, Cloudflare Tunnel, Docker ingress)
        // and `trusted_proxies` / Laravel TrustProxies is NOT configured, every visitor appears as 127.0.0.1
        // and bypasses the firewall entirely. Configure trusted proxies, or remove these entries.
        'ips' => [
            '127.0.0.1',
            '::1',
        ],
        // Log a warning (at most once per hour, via cache) when a bypass IP sends X-Forwarded-For from an
        // untrusted peer, which indicates the misconfiguration above.
        'warn_on_forwarded_localhost' => true,
        // Glob-style path patterns (leading slash optional) always allowed through the firewall.
        'paths' => [
            'up',
            '.well-known/*',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Attack probe detection (cheap 404 on scanner paths)
    |--------------------------------------------------------------------------
    */
    'probes' => [
        'enabled' => true,
        'status_code' => 404,
        'patterns' => [
            'wp-login.php',
            'wp-admin',
            'wp-admin/*',
            'wp-includes/*',
            'wp-content/*',
            'xmlrpc.php',
            '.env',
            '.env.*',
            '.git',
            '.git/*',
            '.svn/*',
            '.hg/*',
            '.aws/*',
            '.ssh/*',
            'phpmyadmin',
            'phpmyadmin/*',
            'pma/*',
            'vendor/*',
            'cgi-bin/*',
            'eval-stdin.php',
            'phpunit/*',
            'actuator/*',
            'config.php',
            'wlwmanifest.xml',
        ],
        // Additional application-specific patterns.
        'extra_patterns' => [],
    ],

    /*
    |--------------------------------------------------------------------------
    | Cache-backed Auto-Ban (fail2ban style)
    |--------------------------------------------------------------------------
    */
    'auto_ban' => [
        'enabled' => true,
        // Number of probe / rate-limit strikes within `window_minutes` before banning the IP.
        'threshold' => 5,
        'window_minutes' => 10,
        'duration_minutes' => 60,
        // Persist auto-bans as expiring FirewallRule rows so admins can inspect & unban them in Filament.
        // Persisted bans are enforced via cache keys (not the per-request compiled deny list) and
        // re-hydrated from the DB after a cache flush.
        'persist_rule' => true,
        // Maximum persisted temporary-ban rows (auto_ban / loginguard / ban). Expired rows are pruned first,
        // then those closest to expiry. 0 = unlimited.
        'max_persisted' => 10000,
        // IPv6 bans, strikes and event dedupe apply to the whole network of this prefix (attackers typically
        // control at least a /64). Set 128 to ban single IPv6 addresses.
        'ipv6_prefix' => 64,
    ],

    /*
    |--------------------------------------------------------------------------
    | Rate limiting (applies to origin requests reaching ProtectWithFirewall)
    |--------------------------------------------------------------------------
    */
    'rate_limit' => [
        'enabled' => true,
        // Per client IP (and scope). Many users behind one NAT/office IP share this budget.
        'max_attempts' => 120,
        'decay_seconds' => 60,
        // Count rate-limit violations toward auto-ban strikes.
        'count_toward_auto_ban' => false,
        // Glob-style paths never counted (Livewire update/upload/asset endpoints poll frequently).
        'except_paths' => [
            'livewire/*',
            'livewire-*/*',
        ],
        // Apply the rate limit to Filament panel requests via protectPanel(). Off by default because
        // Livewire polling (tables, notifications) from several admins behind one NAT would trip it.
        'apply_to_panels' => false,
    ],

    /*
    |--------------------------------------------------------------------------
    | Security headers middleware
    |--------------------------------------------------------------------------
    */
    'headers' => [
        'enabled' => true,
        'x_content_type_options' => 'nosniff',
        'referrer_policy' => 'strict-origin-when-cross-origin',
        'permissions_policy' => 'camera=(), microphone=(), geolocation=()',
        // Applied only when the response does not already set X-Frame-Options or CSP frame-ancestors.
        'x_frame_options' => 'SAMEORIGIN',
        // Applied only on HTTPS requests. Set to null to disable HSTS.
        'strict_transport_security' => 'max-age=31536000; includeSubDomains',
    ],

    /*
    |--------------------------------------------------------------------------
    | Blocked request event logging
    |--------------------------------------------------------------------------
    */
    'events' => [
        'enabled' => true,
        // Throttle identical (ip, reason) DB inserts per window so attack floods never overwhelm SQL.
        // IPv6 addresses are deduped per /64 (see auto_ban.ipv6_prefix).
        'dedupe_seconds' => 60,
        // Hard ceiling on event rows inserted per minute across all IPs (0 = unlimited).
        'max_per_minute' => 300,
        // Pruned daily by the scheduled `filament-firewall:cleanup` (maintenance.cleanup).
        'retention_days' => 30,
    ],

    /*
    |--------------------------------------------------------------------------
    | Filament admin authorization & navigation
    |--------------------------------------------------------------------------
    */
    'authorization' => [
        // Gate ability required to view firewall rules/events (null = any authenticated panel user;
        // override per panel via ->authorizeViewUsing()).
        'view' => null,
        // Gate ability required to create/edit/delete rules and ban/allow/unban IPs (falls back to `view`).
        // SECURE DEFAULT: when neither this, `view`, nor a plugin callback is configured, management is DENIED
        // and the resources are read-only.
        'manage' => null,
    ],

    'navigation' => [
        'group' => 'Security',
        'rules_sort' => 90,
        'events_sort' => 91,
    ],

    /*
    |--------------------------------------------------------------------------
    | Optional integrations & scheduled maintenance
    |--------------------------------------------------------------------------
    */
    'integrations' => [
        'loginguard' => [
            // When solution-forest/filament-loginguard fires LoginLockedOut, auto-ban that IP at the firewall layer.
            'auto_ban_on_lockout' => true,
            'ban_minutes' => 60,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Optional AI review (off until a connection is configured)
    |--------------------------------------------------------------------------
    | A scheduled job groups recent blocked requests per IP (IPv6 per /64), asks an AI model for a verdict,
    | confidence and short evidence, and stores the result for admin review. It never runs on the request
    | path: AI errors, timeouts or budget limits never affect traffic. The AI can only ban (temporarily);
    | allowing or unbanning stays a human decision.
    */
    'ai' => [
        'enabled' => (bool) env('FILAMENT_FIREWALL_AI_ENABLED', false),

        // Name of an entry in `connections`.
        'connection' => env('FILAMENT_FIREWALL_AI_CONNECTION', 'openai'),

        'connections' => [
            // Any OpenAI-compatible Chat Completions endpoint: OpenAI, OpenRouter, LiteLLM, Cloudflare AI Gateway,
            // an in-house gateway, or a local Ollama / LM Studio / vLLM server (`http://127.0.0.1:11434/v1`).
            'openai' => [
                'driver' => 'openai_compatible',
                'base_url' => env('FILAMENT_FIREWALL_AI_BASE_URL', 'https://api.openai.com/v1'),
                'api_key' => env('FILAMENT_FIREWALL_AI_API_KEY'),
                'model' => env('FILAMENT_FIREWALL_AI_MODEL', 'gpt-4.1-mini'),
                // json_schema (structured outputs) | json_object | none. Use json_object or none for gateways and
                // local servers that do not support structured outputs; the response is still strictly validated.
                'response_format' => env('FILAMENT_FIREWALL_AI_RESPONSE_FORMAT', 'json_schema'),
                'timeout' => 60,
                // Extra request headers, e.g. gateway auth or OpenRouter attribution.
                'headers' => [],
            ],

            // xAI (Grok) API through its OpenAI-compatible endpoint.
            'xai' => [
                'driver' => 'openai_compatible',
                'base_url' => env('FILAMENT_FIREWALL_AI_XAI_BASE_URL', 'https://api.x.ai/v1'),
                'api_key' => env('FILAMENT_FIREWALL_AI_XAI_API_KEY'),
                'model' => env('FILAMENT_FIREWALL_AI_XAI_MODEL', 'grok-4-fast'),
                'response_format' => 'json_schema',
                'timeout' => 60,
                'headers' => [],
            ],
        ],

        'review' => [
            // Cron expression for the scheduled `filament-firewall:ai-review` run (null disables scheduling).
            'schedule' => '*/15 * * * *',
            // Only blocked requests from this window are analysed.
            'lookback_minutes' => 60,
            // Subjects (IP or IPv6 /64) need at least this many logged blocked requests in the window.
            'min_events' => 3,
            // Subjects sent to the model per call, and the hard ceiling per run.
            'batch_size' => 20,
            'max_subjects_per_run' => 100,
            // A subject that already has a review newer than this is not sent again.
            'reuse_verdict_hours' => 24,
            // Reviews older than this are pruned by `filament-firewall:cleanup`.
            'retention_days' => 90,
        ],

        'auto_ban' => [
            // Temporarily ban subjects the model rates `malicious` with at least `min_confidence`.
            'enabled' => (bool) env('FILAMENT_FIREWALL_AI_AUTO_BAN', true),
            'min_confidence' => 90,
            'duration_minutes' => 1440,
            // Safety cap on AI-issued bans per day (0 = unlimited).
            'max_per_day' => 200,
        ],

        // Hard ceiling on model calls per day across all runs (0 = unlimited).
        'budget' => [
            'max_calls_per_day' => 200,
        ],

        'privacy' => [
            // Send a keyed hash (HMAC with APP_KEY) instead of the IP address. Admins still see the real IP.
            'hash_ip' => (bool) env('FILAMENT_FIREWALL_AI_HASH_IP', true),
            'send_user_agent' => true,
        ],
    ],

    'maintenance' => [
        // Daily prune of expired rules and events older than events.retention_days (requires the Laravel scheduler).
        'cleanup' => [
            'enabled' => true,
            'expression' => '0 3 * * *',
        ],
    ],
];
