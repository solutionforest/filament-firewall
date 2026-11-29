<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // Sorts after create_filament_firewall_ai_reviews_table (package migrations load by file name).
        if (! Schema::hasTable('filament_firewall_ai_reviews') || Schema::hasColumn('filament_firewall_ai_reviews', 'votes')) {
            return;
        }

        Schema::table('filament_firewall_ai_reviews', static function (Blueprint $table): void {
            // Per-model votes when several models review together (ai.consensus); null for a single model.
            $table->json('votes')->nullable()->after('evidence');
        });
    }

    public function down(): void
    {
        if (Schema::hasTable('filament_firewall_ai_reviews') && Schema::hasColumn('filament_firewall_ai_reviews', 'votes')) {
            Schema::table('filament_firewall_ai_reviews', static function (Blueprint $table): void {
                $table->dropColumn('votes');
            });
        }
    }
};
