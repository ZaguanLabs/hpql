<?php

declare(strict_types=1);

namespace Hpql;

/**
 * HPQL/1 binary wire protocol framing and value codecs.
 */
final class Protocol
{
    public const HANDSHAKE_PREAMBLE = "HPQL\x00\x01\x00\x00";
    public const FRAME_HEADER_LEN = 10;

    public const OP_AUTH_REQUEST = 0x01;
    public const OP_AUTH_OK      = 0x02;
    public const OP_PING         = 0x03;
    public const OP_PONG         = 0x04;
    public const OP_CLOSE        = 0x05;
    public const OP_QUERY        = 0x13;
    public const OP_RESULT_SET   = 0x14;
    public const OP_TX_BEGIN     = 0x20;
    public const OP_TX_STARTED   = 0x21;
    public const OP_TX_COMMIT    = 0x22;
    public const OP_TX_ROLLBACK  = 0x23;
    public const OP_TX_OK        = 0x24;
    public const OP_ERROR        = 0xFF;

    public static function encodeFrame(int $streamId, int $opcode, string $payload, int $flags = 0): string
    {
        return pack('VVCC', strlen($payload), $streamId, $opcode, $flags) . $payload;
    }

    /**
     * @param mixed $data
     */
    public static function encodeJsonFrame(int $streamId, int $opcode, mixed $data): string
    {
        $json = json_encode($data, JSON_THROW_ON_ERROR);
        return self::encodeFrame($streamId, $opcode, $json);
    }

    /**
     * Encodes a PHP parameter value into HPQL's tagged wire Value representation.
     */
    public static function encodeParam(mixed $value): mixed
    {
        if ($value === null) {
            return 'Null';
        }
        if (is_bool($value)) {
            return ['Bool' => $value];
        }
        if (is_int($value)) {
            return ['I64' => $value];
        }
        if (is_float($value)) {
            return ['F64' => $value];
        }
        if (is_string($value)) {
            return ['Str' => $value];
        }
        if (is_array($value) && array_is_list($value)) {
            $allNumeric = true;
            foreach ($value as $item) {
                if (!is_int($item) && !is_float($item)) {
                    $allNumeric = false;
                    break;
                }
            }
            if ($allNumeric && count($value) > 0) {
                return ['VecF32' => array_map(static fn (int|float $n): float => (float) $n, $value)];
            }
        }

        return ['Json' => json_encode($value, JSON_THROW_ON_ERROR)];
    }

    /**
     * Unwraps HPQL's tagged wire Value into native PHP values (recursively decoding NestedRows).
     */
    public static function decodeValue(mixed $raw): mixed
    {
        if ($raw === 'Null' || $raw === null) {
            return null;
        }
        if (!is_array($raw)) {
            return $raw;
        }
        foreach (['Bool', 'I32', 'I64', 'F64', 'Str', 'Uuid', 'Timestamp', 'Date', 'VecF32'] as $tag) {
            if (array_key_exists($tag, $raw)) {
                return $raw[$tag];
            }
        }
        if (array_key_exists('Bytes', $raw) && is_array($raw['Bytes'])) {
            return pack('C*', ...$raw['Bytes']);
        }
        if (array_key_exists('Json', $raw) && is_string($raw['Json'])) {
            return json_decode($raw['Json'], true, 512, JSON_THROW_ON_ERROR);
        }
        if (array_key_exists('NestedRows', $raw) && is_array($raw['NestedRows'])) {
            return array_map(
                static fn (array $row): array => array_map([self::class, 'decodeValue'], $row['values'] ?? []),
                $raw['NestedRows'],
            );
        }
        return $raw;
    }
}
