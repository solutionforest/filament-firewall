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
        'ai_reviews_sort' => 92,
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
    | Optional ForestFirewall Control Plane connector (off by default)
    |--------------------------------------------------------------------------
    | Pushes app-layer blocked events and filament-loginguard lockouts to a
    | ForestFirewall Control Plane, and pulls Ed25519-signed fleet rules down
    | into this package's local rules. Nothing is sent unless enabled + URL +
    | token are all configured.
    */
    'connector' => [
        'enabled' => (bool) env('FILAMENT_FIREWALL_CONNECTOR_ENABLED', false),
        'url' => env('FILAMENT_FIREWALL_CONNECTOR_URL'),
        // A Guardian API token from the ForestFirewall server enrollment.
        'token' => env('FILAMENT_FIREWALL_CONNECTOR_TOKEN'),
        // Base64 Ed25519 verifying key printed by the Control Plane at enrollment.
        'public_key' => env('FILAMENT_FIREWALL_CONNECTOR_PUBLIC_KEY'),
        'verify_signature' => (bool) env('FILAMENT_FIREWALL_CONNECTOR_VERIFY_SIGNATURE', true),
        'verify_tls' => (bool) env('FILAMENT_FIREWALL_CONNECTOR_VERIFY_TLS', true),
        'timeout' => (int) env('FILAMENT_FIREWALL_CONNECTOR_TIMEOUT', 10),
        // Queue pushes/rule pulls so requests never wait on the Control Plane.
        'queue' => (bool) env('FILAMENT_FIREWALL_CONNECTOR_QUEUE', true),
        // Optional scope stored on pulled rules (null = global).
        'scope' => env('FILAMENT_FIREWALL_CONNECTOR_SCOPE'),
        // Cron expression for `filament-firewall:forest-sync` (null disables scheduling).
        'sync_schedule' => env('FILAMENT_FIREWALL_CONNECTOR_SYNC_SCHEDULE', '*/5 * * * *'),
        // Push at most one event per IP + reason in this window (0 disables de-duplication).
        'push_throttle_seconds' => (int) env('FILAMENT_FIREWALL_CONNECTOR_PUSH_THROTTLE', 60),
    ],

    /*
    |--------------------------------------------------------------------------
    | Optional AI review (off until a connection is configured)
    |--------------------------------------------------------------------------
    | Blocked requests queue a review job (and a scheduled job runs as a fallback) that groups recent blocked
    | requests per IP (IPv6 per /64), asks an AI model for a verdict, confidence and short evidence, and stores
    | the result for admin review. It never runs on the request path: the request is answered at once, and AI
    | errors, timeouts or budget limits never affect traffic. By default the AI only recommends a ban and an
    | admin decides (`auto_ban.mode`); allowing or unbanning is always a human decision.
    */
    'ai' => [
        'enabled' => (bool) env('FILAMENT_FIREWALL_AI_ENABLED', false),

        // Optional Laravel Pennant feature (requires laravel/pennant). When set, AI also needs this feature to be
        // active for the global (null) scope, so it can be switched on and off at runtime without a deploy:
        // Feature::for(null)->activate('filament-firewall-ai') / ->deactivate('filament-firewall-ai').
        'feature' => env('FILAMENT_FIREWALL_AI_FEATURE'),
        // How long the Pennant result is cached (keeps Pennant storage off the request path). 0 = no cache.
        'feature_cache_seconds' => 30,

        // Name of an entry in `connections`.
        'connection' => env('FILAMENT_FIREWALL_AI_CONNECTION', 'default'),

        'connections' => [
            // laravel/ai: configure providers and API keys in config/ai.php (`php artisan vendor:publish --tag=ai-config`).
            // Covers OpenAI, Anthropic, Gemini, xAI, OpenRouter, Groq, DeepSeek, Mistral, Azure, Bedrock, Ollama and any
            // OpenAI-compatible gateway (provider `openai-compatible`, OPENAI_COMPATIBLE_URL / OPENAI_COMPATIBLE_API_KEY).
            'default' => [
                'driver' => 'laravel_ai',
                // Provider name from config/ai.php (null = ai.default).
                'provider' => env('FILAMENT_FIREWALL_AI_PROVIDER'),
                // Model name (null = the provider's default text model).
                'model' => env('FILAMENT_FIREWALL_AI_MODEL'),
                'timeout' => 60,
            ],

            // Local subscription login (experimental): runs a coding-agent CLI that is installed and logged in for
            // the OS user running the scheduler / queue (`claude login`, `codex login`, `cursor-agent login`,
            // `opencode auth login`, pi `/login`, `grok login`). No API key needed. Presets: claude, codex, cursor,
            // opencode, pi, grok. Override `command` (list of arguments) if your CLI version needs other flags.
            // Not for serverless hosts. Check that your subscription's terms allow automated use.
            'cli' => [
                'driver' => 'cli',
                'preset' => env('FILAMENT_FIREWALL_AI_CLI', 'claude'),
                // Optional model name passed with the preset's model flag.
                'model' => env('FILAMENT_FIREWALL_AI_CLI_MODEL'),
                'timeout' => 180,
                // Extra environment variables for the CLI process (e.g. a custom HOME or PATH).
                'env' => [],
            ],
        ],

        // Several models vote on every subject; an auto-ban needs at least `min_agree` of them to rate it
        // `malicious` with confidence >= auto_ban.min_confidence. Without that agreement the review is stored for
        // an admin and nothing is banned. Each model costs one call per batch (counted against the budget).
        'consensus' => [
            'enabled' => (bool) env('FILAMENT_FIREWALL_AI_CONSENSUS', false),
            // Connection names from `connections`, or inline laravel/ai entries: ['provider' => 'anthropic', 'model' => null].
            'models' => [
                // ['provider' => 'openai'],
                // ['provider' => 'anthropic'],
                // ['provider' => 'gemini'],
                // 'cli',
            ],
            'min_agree' => 2,
        ],

        'review' => [
            // Queue a review shortly after a request is blocked, so the verdict is ready before the IP's next
            // requests. Needs a queue worker; skipped for the `sync` queue connection (the schedule below still runs).
            'queue' => [
                'enabled' => (bool) env('FILAMENT_FIREWALL_AI_QUEUE', true),
                // Null = the app's default queue connection / queue.
                'connection' => env('FILAMENT_FIREWALL_AI_QUEUE_CONNECTION'),
                'queue' => env('FILAMENT_FIREWALL_AI_QUEUE_NAME'),
                // Wait before reviewing so a burst of requests is reviewed together.
                'delay_seconds' => 10,
                // At most one queued review per scope in this window.
                'debounce_seconds' => 60,
            ],
            // Cron expression for the scheduled `filament-firewall:ai-review` run (null disables scheduling).
            // With the queue trigger on, this is a fallback that catches anything the queue missed.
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
            // Act on subjects the model rates `malicious` with at least `min_confidence` (and, with consensus,
            // enough agreeing models).
            'enabled' => (bool) env('FILAMENT_FIREWALL_AI_AUTO_BAN', true),
            // Who makes the final decision:
            // - approve (default): nothing is blocked; the AI recommends and an admin approves or rejects the ban.
            // - auto:    the AI bans right away (temporarily); an admin confirms the ban or unblocks it.
            'mode' => env('FILAMENT_FIREWALL_AI_BAN_MODE', 'approve'),
            'min_confidence' => 90,
            'duration_minutes' => 1440,
            // Safety cap on AI-issued bans per day (0 = unlimited).
            'max_per_day' => 200,
        ],

        // Hard ceiling on model calls per day across all runs (0 = unlimited).
        'budget' => [
            'max_calls_per_day' => 200,
        ],

        // Visitor unblock appeals: blocked visitors (deny rule / temporary ban) get a signed link in the 403
        // response to a small form. The AI scores each appeal; only an admin can approve (allow + unban) it.
        'appeals' => [
            'enabled' => (bool) env('FILAMENT_FIREWALL_AI_APPEALS', true),
            // Route path of the appeal form (bypasses the firewall; no session or cookies are used).
            'path' => 'firewall/appeal',
            // Block reasons whose 403 response includes the appeal link.
            'reasons' => ['deny_rule', 'auto_ban'],
            'link_ttl_minutes' => 60,
            'max_per_ip_per_day' => 1,
            'message_max_length' => 1000,
            // Stop accepting appeals while this many are waiting for a decision (0 = unlimited).
            'max_pending' => 500,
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
