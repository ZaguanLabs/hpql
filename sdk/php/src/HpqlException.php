<?php

declare(strict_types=1);

namespace Hpql;

use RuntimeException;

final class HpqlException extends RuntimeException
{
    public function __construct(
        public readonly int $statusCode,
        string $message,
    ) {
        parent::__construct($message, $statusCode);
    }
}
