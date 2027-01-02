<?php

declare(strict_types=1);

namespace Hpql;

/**
 * Explicit wrapper for binding `Json` parameters in HPQL queries (including
 * numeric arrays such as `[1, 2, 3]` that would otherwise encode as `VecF32`).
 */
final class HpqlJson
{
    public readonly string $json;

    /**
     * @param mixed $value Native PHP value to JSON-encode, or a pre-encoded JSON string when `$alreadyEncoded` is true.
     */
    public function __construct(mixed $value, bool $alreadyEncoded = false)
    {
        if ($alreadyEncoded) {
            if (!is_string($value)) {
                throw new \InvalidArgumentException('Pre-encoded HpqlJson value must be a JSON string');
            }
            $this->json = $value;
        } else {
            $this->json = json_encode($value, JSON_THROW_ON_ERROR);
        }
    }

    /**
     * Wraps an already-encoded JSON string without double-encoding it.
     */
    public static function fromRaw(string $json): self
    {
        return new self($json, true);
    }
}
