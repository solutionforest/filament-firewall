<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Ai\Drivers;

use Illuminate\Contracts\Cache\Lock;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Process\Exceptions\ProcessTimedOutException;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Str;
use SolutionForest\FilamentFirewall\Ai\AiException;
use SolutionForest\FilamentFirewall\Ai\Contracts\AiDriver;
use Throwable;

/**
 * Runs a locally installed, already logged-in coding-agent CLI (Claude Code, Codex, Cursor, opencode, pi,
 * Grok Build) so reviews can use an existing subscription instead of an API key.
 *
 * Each call runs in a fresh empty temporary directory, with tools disabled or read-only where the CLI allows it,
 * one call at a time. The driver only executes the binary: it never reads the CLI's stored credentials.
 */
final readonly class CliDriver implements AiDriver
{
    /**
     * Built-in presets. Placeholders: `{prompt}` (the full prompt as one argument), `{schema}` (JSON Schema),
     * `{schema_file}` / `{output_file}` (paths in the temporary directory) and `{model}` (expands to the model
     * flag and value, or to nothing). Without `{prompt}` the prompt is written to stdin.
     *
     * `output`: `envelope` (JSON with `structured_output` / `result`), `file` (read `{output_file}`), `text`.
     *
     * @var array<string, array{command: list<string>, model_flag: string|null, output: string}>
     */
    public const array PRESETS = [
        'claude' => [
            'command' => ['claude', '--print', '--output-format', 'json', '--tools', '', '--no-session-persistence', '--strict-mcp-config', '{model}', '--json-schema', '{schema}'],
            'model_flag' => '--model',
            'output' => 'envelope',
        ],
        'codex' => [
            'command' => ['codex', 'exec', '--skip-git-repo-check', '--ephemeral', '--sandbox', 'read-only', '--color', 'never', '{model}', '--output-schema', '{schema_file}', '--output-last-message', '{output_file}', '-'],
            'model_flag' => '--model',
            'output' => 'file',
        ],
        'cursor' => [
            'command' => ['cursor-agent', '--print', '--output-format', 'json', '--mode', 'ask', '--trust', '{model}', '{prompt}'],
            'model_flag' => '--model',
            'output' => 'envelope',
        ],
        'opencode' => [
            'command' => ['opencode', 'run', '--pure', '--agent', 'plan', '{model}', '{prompt}'],
            'model_flag' => '--model',
            'output' => 'text',
        ],
        'pi' => [
            'command' => ['pi', '--print', '--no-tools', '--no-session', '--no-context-files', '--no-extensions', '--no-skills', '{model}', '{prompt}'],
            'model_flag' => '--model',
            'output' => 'text',
        ],
        // xAI Grok Build (beta). Its headless interface is not stable yet: override `command` if it changes.
        'grok' => [
            'command' => ['grok', 'exec', '{prompt}'],
            'model_flag' => null,
            'output' => 'text',
        ],
    ];

    /**
     * @param  list<string>  $command
     * @param  array<string, string>  $env
     */
    public function __construct(
        private string $name,
        private array $command,
        private string $output = 'text',
        private ?string $model = null,
        private ?string $modelFlag = null,
        private int $timeout = 180,
        private array $env = [],
    ) {}

    /**
     * @param  array<array-key, mixed>  $config
     */
    public static function fromConfig(array $config): self
    {
        $presetName = is_string($config['preset'] ?? null) ? $config['preset'] : null;
        $preset = $presetName !== null ? (self::PRESETS[$presetName] ?? null) : null;

        if ($presetName !== null && $preset === null) {
            throw new AiException("Unknown CLI preset [{$presetName}]. Available: ".implode(', ', array_keys(self::PRESETS)).'.');
        }

        $command = [];

        foreach (is_array($config['command'] ?? null) ? $config['command'] : ($preset['command'] ?? []) as $part) {
            if (is_string($part)) {
                $command[] = $part;
            }
        }

        if ($command === [] || trim($command[0]) === '') {
            throw new AiException('The CLI AI connection needs a `preset` or a non-empty `command` list.');
        }

        $env = [];

        foreach (is_array($config['env'] ?? null) ? $config['env'] : [] as $key => $value) {
            if (is_string($key) && (is_string($value) || is_numeric($value))) {
                $env[$key] = (string) $value;
            }
        }

        $model = is_string($config['model'] ?? null) && trim($config['model']) !== '' ? trim($config['model']) : null;
        $modelFlag = array_key_exists('model_flag', $config) ? $config['model_flag'] : ($preset['model_flag'] ?? null);
        $output = is_string($config['output'] ?? null) ? $config['output'] : ($preset['output'] ?? 'text');
        $timeout = $config['timeout'] ?? 180;

        return new self(
            name: $presetName ?? basename($command[0]),
            command: $command,
            output: in_array($output, ['envelope', 'file', 'text'], true) ? $output : 'text',
            model: $model,
            modelFlag: is_string($modelFlag) && $modelFlag !== '' ? $modelFlag : null,
            timeout: max(1, is_numeric($timeout) ? (int) $timeout : 180),
            env: $env,
        );
    }

    public function complete(string $system, string $prompt, array $jsonSchema): string
    {
        $schema = (string) json_encode($jsonSchema, JSON_UNESCAPED_SLASHES);
        $fullPrompt = $system
            ."\n\nRespond with only one JSON object that matches this JSON Schema, with no other text:\n".$schema
            ."\n\n".$prompt;

        $lock = $this->lock();

        try {
            $lock?->block($this->timeout);
        } catch (LockTimeoutException) {
            throw new AiException('Another AI CLI call is still running; try again later.');
        }

        $directory = rtrim(sys_get_temp_dir(), DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR.'filament-firewall-ai-'.Str::random(16);

        try {
            File::ensureDirectoryExists($directory, 0700);
            $schemaFile = $directory.DIRECTORY_SEPARATOR.'schema.json';
            $outputFile = $directory.DIRECTORY_SEPARATOR.'answer.txt';
            File::put($schemaFile, $schema);

            [$arguments, $usesStdin] = $this->arguments($fullPrompt, $schema, $schemaFile, $outputFile);

            $pending = Process::path($directory)->timeout($this->timeout)->env($this->env);

            if ($usesStdin) {
                $pending = $pending->input($fullPrompt);
            }

            try {
                $result = $pending->run($arguments);
            } catch (ProcessTimedOutException) {
                throw new AiException(sprintf('The %s CLI did not answer within %d seconds.', $this->name, $this->timeout));
            }

            if ($result->failed()) {
                $error = trim($result->errorOutput()) !== '' ? $result->errorOutput() : $result->output();

                throw new AiException(sprintf(
                    'The %s CLI exited with code %s: %s',
                    $this->name,
                    (string) ($result->exitCode() ?? '?'),
                    mb_substr(trim($error), 0, 300),
                ));
            }

            $answer = match ($this->output) {
                'envelope' => $this->fromEnvelope($result->output()),
                'file' => File::exists($outputFile) ? File::get($outputFile) : $result->output(),
                default => $result->output(),
            };
        } catch (AiException $exception) {
            throw $exception;
        } catch (Throwable $exception) {
            throw new AiException(sprintf('The %s CLI could not be run: %s', $this->name, mb_substr($exception->getMessage(), 0, 300)), previous: $exception);
        } finally {
            File::deleteDirectory($directory);
            $lock?->release();
        }

        if (trim($answer) === '') {
            throw new AiException("The {$this->name} CLI returned an empty answer.");
        }

        return $answer;
    }

    public function label(): string
    {
        return 'cli:'.$this->name.($this->model !== null ? ':'.$this->model : '');
    }

    /**
     * @return array{0: list<string>, 1: bool}
     */
    private function arguments(string $prompt, string $schema, string $schemaFile, string $outputFile): array
    {
        $arguments = [];
        $usesStdin = true;

        foreach ($this->command as $part) {
            if ($part === '{model}') {
                if ($this->model !== null && $this->modelFlag !== null) {
                    $arguments[] = $this->modelFlag;
                    $arguments[] = $this->model;
                }

                continue;
            }

            if (str_contains($part, '{prompt}')) {
                $usesStdin = false;
            }

            $arguments[] = strtr($part, [
                '{prompt}' => $prompt,
                '{schema}' => $schema,
                '{schema_file}' => $schemaFile,
                '{output_file}' => $outputFile,
            ]);
        }

        return [$arguments, $usesStdin];
    }

    /**
     * Claude Code / Cursor `--output-format json`: `{"is_error":false,"result":"...","structured_output":{...}}`.
     */
    private function fromEnvelope(string $stdout): string
    {
        $decoded = json_decode(trim($stdout), true);

        if (! is_array($decoded)) {
            return $stdout;
        }

        if (($decoded['is_error'] ?? false) === true) {
            $message = is_string($decoded['result'] ?? null) ? $decoded['result'] : 'unknown error';

            throw new AiException("The {$this->name} CLI reported an error: ".mb_substr($message, 0, 300));
        }

        if (is_array($decoded['structured_output'] ?? null)) {
            return (string) json_encode($decoded['structured_output']);
        }

        return is_string($decoded['result'] ?? null) ? $decoded['result'] : $stdout;
    }

    /**
     * Serialize CLI calls (scheduled review, Ask AI and appeal scoring may overlap) when the cache supports locks.
     */
    private function lock(): ?Lock
    {
        $storeName = config('filament-firewall.cache.store');
        $store = (is_string($storeName) && trim($storeName) !== '' ? Cache::store(trim($storeName)) : Cache::store())->getStore();

        return $store instanceof LockProvider ? $store->lock('filament_firewall:ai:cli', $this->timeout + 30) : null;
    }
}
