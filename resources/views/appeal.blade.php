<!DOCTYPE html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title>Request access</title>
    <style>
        body { margin: 0; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; background: #f4f4f5; color: #18181b; }
        main { max-width: 32rem; margin: 4rem auto; padding: 2rem; background: #fff; border-radius: .75rem; box-shadow: 0 1px 3px rgba(0,0,0,.1); }
        h1 { font-size: 1.25rem; margin: 0 0 1rem; }
        p { line-height: 1.5; }
        label { display: block; font-weight: 600; margin: 1rem 0 .25rem; }
        textarea, input { width: 100%; box-sizing: border-box; padding: .5rem; border: 1px solid #d4d4d8; border-radius: .375rem; font: inherit; }
        textarea { min-height: 8rem; }
        button { margin-top: 1rem; padding: .5rem 1rem; border: 0; border-radius: .375rem; background: #18181b; color: #fff; font: inherit; cursor: pointer; }
        .errors { background: #fef2f2; color: #991b1b; padding: .75rem 1rem; border-radius: .375rem; }
        .hint { color: #71717a; font-size: .875rem; }
        .hp { position: absolute; left: -10000px; }
    </style>
</head>
<body>
<main>
@switch($state)
    @case('form')
        <h1>Request access</h1>
        <p>Your connection was blocked by this site's firewall. If you think this is a mistake, tell us briefly what you were doing. A person will review your request.</p>
        @if (! empty($errors))
            <div class="errors" role="alert">
                @foreach ($errors as $error)
                    <div>{{ $error }}</div>
                @endforeach
            </div>
        @endif
        <form method="post" action="{{ request()->fullUrl() }}">
            <label for="message">What were you trying to do?</label>
            <textarea id="message" name="message" required minlength="10" maxlength="{{ (int) config('filament-firewall.ai.appeals.message_max_length', 1000) }}">{{ $old['message'] ?? '' }}</textarea>
            <label for="contact">Email (optional)</label>
            <input id="contact" name="contact" type="email" maxlength="255" value="{{ $old['contact'] ?? '' }}">
            <div class="hp" aria-hidden="true">
                <label for="website">Leave this empty</label>
                <input id="website" name="website" type="text" tabindex="-1" autocomplete="off">
            </div>
            <button type="submit">Send request</button>
            <p class="hint">Your request and information about your blocked requests may be checked with an automated assistant before a person decides.</p>
        </form>
        @break
    @case('thanks')
        <h1>Request received</h1>
        <p>Thank you. Your request will be reviewed. If access is restored, this site will simply start working again for you.</p>
        @break
    @case('not_blocked')
        <h1>You're not blocked</h1>
        <p>Your connection is not currently blocked. You can go back and try again.</p>
        @break
    @case('refused')
        <h1>Request limit reached</h1>
        <p>We already have a request from your connection, or too many requests were sent. Please try again later.</p>
        @break
    @default
        <h1>Link expired</h1>
        <p>This link has expired or is not valid for your connection. Open the blocked page again to get a new link.</p>
@endswitch
</main>
</body>
</html>
