<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('filament_firewall_rules', static function (Blueprint $table): void {
            $table->id();
            $table->string('scope', 120)->nullable()->index();
            $table->string('ip', 45);
            $table->unsignedTinyInteger('prefix_size')->nullable();
            $table->string('action', 16)->default('deny');
            $table->string('source', 32)->default('manual');
            $table->string('reason', 255)->nullable();
            $table->timestamp('expires_at')->nullable()->index();
            $table->unsignedBigInteger('created_by')->nullable();
            $table->timestamps();
            $table->softDeletes();

            $table->index(['scope', 'action', 'expires_at'], 'ffw_rules_scope_action_exp_idx');
            $table->index(['ip', 'scope'], 'ffw_rules_ip_scope_idx');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('filament_firewall_rules');
    }
};
