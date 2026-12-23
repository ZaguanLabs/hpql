<?php

declare(strict_types=1);

namespace Hpql;

/**
 * Explicit wrapper for binding binary `Bytes` parameters in HPQL queries.
 */
final class HpqlBytes
{
    public function __construct(public readonly string $bytes)
    {
    }
}
