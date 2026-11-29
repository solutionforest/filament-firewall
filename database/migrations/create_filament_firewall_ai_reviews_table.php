<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('filament_firewall_ai_reviews', static function (Blueprint $table): void {
            $table->id();
            $table->string('scope', 120)->nullable()->index();
            // traffic | appeal
            $table->string('kind', 16)->default('traffic');
            // Ban subject: canonical IPv4 address or IPv6 network in CIDR form (default /64).
            $table->string('subject', 64);
            // Most recent concrete IP seen for the subject (what Ban / Allow act on).
            $table->string('ip', 45);
            $table->string('verdict', 16)->index();
            $table->unsignedTinyInteger('confidence')->default(0);
            $table->string('summary', 500);
            $table->json('evidence')->nullable();
            // Appeal text and optional contact supplied by the visitor (kind = appeal).
            $table->text('message')->nullable();
            $table->string('contact', 255)->nullable();
            $table->string('model', 120)->nullable();
            $table->unsignedInteger('event_count')->default(0);
            $table->timestamp('first_seen_at')->nullable();
            $table->timestamp('last_seen_at')->nullable();
            $table->string('status', 16)->default('pending')->index();
            $table->unsignedBigInteger('reviewed_by')->nullable();
            $table->timestamp('reviewed_at')->nullable();
            $table->timestamps();

            $table->index(['subject', 'scope', 'created_at'], 'ffw_ai_reviews_subject_idx');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('filament_firewall_ai_reviews');
    }
};
