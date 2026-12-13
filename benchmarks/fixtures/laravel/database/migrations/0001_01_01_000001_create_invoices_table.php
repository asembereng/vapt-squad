<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('invoices', function (Blueprint $table) {
            $table->id();
            $table->unsignedBigInteger('organisation_id');
            $table->string('number')->unique();
            $table->decimal('total', 12, 2);
            $table->string('status')->default('open');
            $table->timestamps();
        });
        Schema::create('invoice_lines', function (Blueprint $table) {
            $table->id();
            $table->foreignId('invoice_id')->constrained();
            $table->string('description');
            $table->decimal('amount', 12, 2);
            $table->timestamps();
        });
    }
};
