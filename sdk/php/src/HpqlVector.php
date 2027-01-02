<?php

declare(strict_types=1);

namespace Hpql;

/**
 * Explicit wrapper for binding `VecF32` vector parameters in HPQL queries.
 */
final class HpqlVector
{
    /** @var list<float> */
    public readonly array $values;

    /**
     * @param list<int|float> $values
     */
    public function __construct(array $values)
    {
        if (!array_is_list($values)) {
            throw new \InvalidArgumentException('HpqlVector requires a sequential list of numbers');
        }
        $normalized = [];
        foreach ($values as $v) {
            if ((!is_int($v) && !is_float($v)) || (is_float($v) && !is_finite($v))) {
                throw new \InvalidArgumentException('HpqlVector elements must be finite int or float values');
            }
            $normalized[] = (float) $v;
        }
        $this->values = $normalized;
    }
}
