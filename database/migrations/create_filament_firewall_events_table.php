<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('filament_firewall_events', static function (Blueprint $table): void {
            $table->id();
            $table->string('scope', 120)->nullable()->index();
            $table->string('ip', 45)->index();
            $table->string('reason', 48)->index();
            $table->string('method', 10)->default('GET');
            $table->string('path', 512);
            $table->string('user_agent', 255)->nullable();
            $table->unsignedSmallInteger('status_code')->default(403);
            $table->timestamp('created_at')->nullable()->index();

            $table->index(['scope', 'created_at'], 'ffw_events_scope_created_idx');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('filament_firewall_events');
    }
};
