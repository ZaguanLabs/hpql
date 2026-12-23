<?php

declare(strict_types=1);

namespace Hpql;

use RuntimeException;

final class HpqlException extends RuntimeException
{
    public readonly ?string $limitKind;

    public function __construct(
        public readonly int $statusCode,
        string $message,
        ?string $limitKind = null,
    ) {
        parent::__construct($message, $statusCode);
        if ($statusCode === 413 && $limitKind === null) {
            $inferred = 'other';
            foreach (['work', 'memory', 'frame', 'deadline'] as $kind) {
                if (str_contains($message, $kind)) {
                    $inferred = $kind;
                    break;
                }
            }
            $this->limitKind = $inferred;
        } else {
            $this->limitKind = $limitKind;
        }
    }
}
