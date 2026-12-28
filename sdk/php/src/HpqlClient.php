<?php

declare(strict_types=1);

namespace Hpql;

/**
 * Native PHP 8.2+ client for `hpqld` over Unix sockets, TLS 1.3, and opt-in TCP.
 */
final class HpqlClient
{
    private const READ_CHUNK_SIZE = 65536;

    /** @var resource|null */
    private $stream;
    private int $nextStreamId = 1;
    private bool $poisoned = false;
    public readonly string $serverVersion;
    public readonly int $sessionId;
    public readonly string $database;

    /**
     * @param resource $stream
     */
    private function __construct($stream, string $serverVersion, int $sessionId, string $database)
    {
        $this->stream = $stream;
        $this->serverVersion = $serverVersion;
        $this->sessionId = $sessionId;
        $this->database = $database;
    }

    /**
     * Connects to `hpqld` via Unix domain socket (preferred), TLS 1.3, or opt-in plaintext TCP.
     *
     * Note: Persistent streams (`STREAM_CLIENT_PERSISTENT`) are intentionally disabled to prevent
     * handshake protocol desynchronization and cross-tenant session bleed across PHP workers.
     *
     * @param array{
     *   socketPath?: string,
     *   host?: string,
     *   port?: int,
     *   insecure?: bool,
     *   caCertPath?: string,
     *   persistent?: bool,
     *   timeoutSeconds?: float,
     *   username: string,
     *   password: string,
     *   database?: string|null
     * } $config
     */
    public static function connect(array $config): self
    {
        $timeout = max(0.1, (float) ($config['timeoutSeconds'] ?? 5.0));
        // Always open a dedicated non-persistent socket to avoid URI-only pool bleed and re-handshake desync.
        $flags = STREAM_CLIENT_CONNECT;

        $contextOptions = [];
        if (!empty($config['socketPath'])) {
            $uri = 'unix://' . $config['socketPath'];
        } else {
            $host = $config['host'] ?? '127.0.0.1';
            $port = $config['port'] ?? 7432;
            if (!empty($config['insecure'])) {
                $uri = "tcp://{$host}:{$port}";
            } else {
                $uri = "tls://{$host}:{$port}";
                $ssl = [
                    'verify_peer' => true,
                    'verify_peer_name' => true,
                    'peer_name' => $host,
                    'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,
                ];
                if (!empty($config['caCertPath'])) {
                    $ssl['cafile'] = $config['caCertPath'];
                }
                $contextOptions['ssl'] = $ssl;
            }
        }

        $ctx = stream_context_create($contextOptions);
        $errno = 0;
        $errstr = '';
        $stream = @stream_socket_client($uri, $errno, $errstr, $timeout, $flags, $ctx);
        if ($stream === false) {
            throw new HpqlException(503, "Failed to connect to {$uri}: {$errstr} ({$errno})");
        }
        stream_set_blocking($stream, true);
        $sec = (int) floor($timeout);
        $usec = (int) round(($timeout - $sec) * 1_000_000);
        stream_set_timeout($stream, $sec, $usec);

        try {
            self::writeAll($stream, Protocol::HANDSHAKE_PREAMBLE);
            self::writeAll($stream, Protocol::encodeJsonFrame(0, Protocol::OP_AUTH_REQUEST, [
                'username' => $config['username'],
                'password' => $config['password'],
                'database' => $config['database'] ?? null,
            ]));

            [$streamId, $opcode, $payload] = self::readFrame($stream);
            if ($streamId !== 0) {
                throw new HpqlException(500, "Unexpected auth stream id: {$streamId}");
            }
            if ($opcode === Protocol::OP_ERROR) {
                $err = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
                throw new HpqlException((int) ($err['code'] ?? 500), (string) ($err['message'] ?? 'auth failed'));
            }
            if ($opcode !== Protocol::OP_AUTH_OK) {
                throw new HpqlException(500, "Unexpected auth opcode: {$opcode}");
            }

            $ok = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
        } catch (\Throwable $e) {
            @fclose($stream);
            throw $e;
        }

        return new self(
            $stream,
            (string) ($ok['server_version'] ?? ''),
            (int) ($ok['session_id'] ?? 0),
            (string) ($ok['database'] ?? 'default'),
        );
    }

    private function poison(): void
    {
        $this->poisoned = true;
        if (is_resource($this->stream)) {
            @fclose($this->stream);
        }
        $this->stream = null;
    }

    public function ping(): void
    {
        if ($this->poisoned || !is_resource($this->stream)) {
            throw new HpqlException(503, 'HPQL connection is closed or poisoned');
        }
        $nonce = "\x01\x02\x03\x04\x05\x06\x07\x08";
        $this->poisoned = true;
        try {
            self::writeAll($this->stream, Protocol::encodeFrame(0, Protocol::OP_PING, $nonce));
            [$streamId, $opcode, $payload] = self::readFrame($this->stream);
            if ($streamId !== 0 || $opcode !== Protocol::OP_PONG || $payload !== $nonce) {
                throw new HpqlException(500, 'Invalid Pong response');
            }
            $this->poisoned = false;
        } catch (\Throwable $e) {
            $this->poison();
            throw $e;
        }
    }

    /**
     * Checks server readiness; setting `$metrics = true` requires global ADMIN or METRICS grants.
     *
     * @return array<string, mixed>
     */
    public function health(bool $metrics = false): array
    {
        if ($this->poisoned || !is_resource($this->stream)) {
            throw new HpqlException(503, 'HPQL connection is closed or poisoned');
        }
        $this->poisoned = true;
        try {
            self::writeAll($this->stream, Protocol::encodeFrame(0, Protocol::OP_HEALTH, $metrics ? "\x01" : ''));
            [$streamId, $opcode, $payload] = self::readFrame($this->stream);
        } catch (\Throwable $e) {
            $this->poison();
            throw $e;
        }
        if ($streamId !== 0) {
            $this->poison();
            throw new HpqlException(500, "Unexpected health stream id: {$streamId}");
        }
        if ($opcode === Protocol::OP_ERROR) {
            $this->poisoned = false;
            $err = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
            throw new HpqlException(
                (int) ($err['code'] ?? 500),
                (string) ($err['message'] ?? 'health failed'),
                isset($err['limit_kind']) ? (string) $err['limit_kind'] : null,
            );
        }
        if ($opcode !== Protocol::OP_HEALTH_STATUS) {
            $this->poison();
            throw new HpqlException(500, "Unexpected health opcode: {$opcode}");
        }
        $this->poisoned = false;
        return json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
    }

    /**
     * Atomically bulk-inserts a batch of rows into `$table` in one transaction (`Opcode::BulkInsert`).
     *
     * @param list<array<string, mixed>> $rows
     */
    public function bulkInsert(string $table, array $rows): int
    {
        if ($this->poisoned || !is_resource($this->stream)) {
            throw new HpqlException(503, 'HPQL connection is closed or poisoned');
        }
        $streamId = $this->nextStreamId;
        $this->nextStreamId = ($this->nextStreamId + 1) & 0xFFFFFFFF;
        if ($this->nextStreamId === 0) {
            $this->nextStreamId = 1;
        }
        $encodedRows = [];
        foreach ($rows as $row) {
            $enc = [];
            foreach ($row as $k => $v) {
                $enc[$k] = Protocol::encodeParam($v);
            }
            $encodedRows[] = (object) $enc;
        }
        $frame = Protocol::encodeJsonFrame($streamId, Protocol::OP_BULK_INSERT, [
            'table' => $table,
            'rows' => $encodedRows,
        ]);
        $this->poisoned = true;
        try {
            self::writeAll($this->stream, $frame);
            [$respStreamId, $opcode, $payload] = self::readFrame($this->stream);
        } catch (\Throwable $e) {
            $this->poison();
            throw $e;
        }
        if ($respStreamId !== $streamId) {
            $this->poison();
            throw new HpqlException(500, "Stream ID mismatch: expected {$streamId}, got {$respStreamId}");
        }
        if ($opcode === Protocol::OP_ERROR) {
            $this->poisoned = false;
            $err = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
            throw new HpqlException(
                (int) ($err['code'] ?? 500),
                (string) ($err['message'] ?? 'bulk insert failed'),
                isset($err['limit_kind']) ? (string) $err['limit_kind'] : null,
            );
        }
        if ($opcode !== Protocol::OP_RESULT_SET) {
            $this->poison();
            throw new HpqlException(500, "Unexpected bulk insert opcode: {$opcode}");
        }
        $this->poisoned = false;
        $body = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
        return (int) ($body['Rows']['affected'] ?? 0);
    }

    /**
     * Executes an HPQL statement with bound `$params`.
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function query(string $statement, array $params = []): array
    {
        if ($this->poisoned || !is_resource($this->stream)) {
            throw new HpqlException(503, 'HPQL connection is closed or poisoned');
        }
        $streamId = $this->nextStreamId;
        $this->nextStreamId = ($this->nextStreamId + 1) & 0xFFFFFFFF;
        if ($this->nextStreamId === 0) {
            $this->nextStreamId = 1;
        }

        $encodedParams = [];
        foreach ($params as $key => $val) {
            $encodedParams[$key] = Protocol::encodeParam($val);
        }

        $frame = Protocol::encodeJsonFrame($streamId, Protocol::OP_QUERY, [
            'tx_id' => 0,
            'statement' => $statement,
            'params' => (object) $encodedParams,
        ]);

        $this->poisoned = true;
        try {
            self::writeAll($this->stream, $frame);
            [$respStreamId, $opcode, $payload] = self::readFrame($this->stream);
        } catch (\Throwable $e) {
            $this->poison();
            throw $e;
        }

        if ($respStreamId !== $streamId) {
            $this->poison();
            throw new HpqlException(500, "Stream ID mismatch: expected {$streamId}, got {$respStreamId}");
        }
        if ($opcode === Protocol::OP_ERROR) {
            $this->poisoned = false;
            $err = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
            throw new HpqlException(
                (int) ($err['code'] ?? 500),
                (string) ($err['message'] ?? 'query failed'),
                isset($err['limit_kind']) ? (string) $err['limit_kind'] : null,
            );
        }
        if ($opcode !== Protocol::OP_RESULT_SET) {
            $this->poison();
            throw new HpqlException(500, "Unexpected response opcode: {$opcode}");
        }
        $this->poisoned = false;

        $body = json_decode($payload, true, 512, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        if (isset($body['Message'])) {
            return ['kind' => 'message', 'text' => (string) $body['Message']];
        }
        if (isset($body['Explain'])) {
            return ['kind' => 'explain', 'text' => (string) $body['Explain']];
        }
        if (isset($body['Rows'])) {
            $cols = $body['Rows']['columns'] ?? [];
            $rows = [];
            foreach ($body['Rows']['rows'] ?? [] as $row) {
                $assoc = [];
                foreach ($cols as $idx => $col) {
                    $assoc[$col] = Protocol::decodeValue($row['values'][$idx] ?? null);
                }
                $rows[] = $assoc;
            }
            return [
                'kind' => 'rows',
                'columns' => $cols,
                'rows' => $rows,
                'nextCursor' => $body['Rows']['next_cursor'] ?? null,
                'affected' => (int) ($body['Rows']['affected'] ?? 0),
                'lastInsertId' => isset($body['Rows']['last_insert_id'])
                    ? (int) $body['Rows']['last_insert_id']
                    : null,
            ];
        }

        throw new HpqlException(500, 'Malformed ResultSet payload');
    }

    /**
     * Convenience wrapper returning hydrated associative rows directly.
     *
     * @param array<string, mixed> $params
     * @return list<array<string, mixed>>
     */
    public function queryRows(string $statement, array $params = []): array
    {
        $res = $this->query($statement, $params);
        if (($res['kind'] ?? '') !== 'rows') {
            throw new HpqlException(500, 'Expected rows result');
        }
        return $res['rows'];
    }

    /**
     * Runs one typed SEARCH batch on the current session snapshot.
     *
     * @param array<string, mixed> $request
     * @return array<string, mixed>
     */
    public function search(string $table, array $request): array
    {
        $ident = Protocol::validateTableIdentifier($table);
        $rows = $this->queryRows("SEARCH {$ident} \$request;", ['request' => $request]);
        $result = $rows[0]['result'] ?? null;
        if (!is_array($result)) {
            throw new HpqlException(500, 'Invalid search response');
        }
        return $result;
    }

    /**
     * Estimates SEARCH scope and page size using the first input without scoring.
     *
     * @param array<string, mixed> $request
     * @return array<string, mixed>
     */
    public function estimateSearch(string $table, array $request): array
    {
        $copy = $request;
        if (isset($copy['inputs']) && is_array($copy['inputs'])) {
            $copy['inputs'] = array_slice($copy['inputs'], 0, 1);
        }
        $copy['estimate_only'] = true;
        $result = $this->search($table, $copy);
        if (!isset($result['estimate']) || !is_array($result['estimate'])) {
            throw new HpqlException(400, 'SEARCH estimate unavailable');
        }
        $estimate = $result['estimate'];
        $estimate['boundary'] = $result['boundary'] ?? null;
        return $estimate;
    }

    /**
     * Reads one page from a table's ordered change feed (`CHANGES`).
     *
     * @param array<string, mixed> $request
     * @return array<string, mixed>
     */
    public function changes(string $table, array $request = []): array
    {
        $ident = Protocol::validateTableIdentifier($table);
        $rows = $this->queryRows("CHANGES {$ident} \$request;", ['request' => $request === [] ? (object) [] : $request]);
        $result = $rows[0]['result'] ?? null;
        if (!is_array($result)) {
            throw new HpqlException(500, 'Invalid changes response');
        }
        return $result;
    }

    /**
     * Runs `$fn($this)` inside an explicit BEGIN/COMMIT block, issuing ROLLBACK on error.
     *
     * @template T
     * @param callable(self): T $fn
     * @return T
     */
    public function transaction(callable $fn): mixed
    {
        $this->query('BEGIN;');
        try {
            $value = $fn($this);
            $this->query('COMMIT;');
            return $value;
        } catch (\Throwable $e) {
            try {
                $this->query('ROLLBACK;');
            } catch (\Throwable) {
                $this->poison();
            }
            throw $e;
        }
    }

    /**
     * Runs `$fn($this)` inside a named savepoint within an active transaction,
     * releasing on success or rolling back to the savepoint on error.
     *
     * @template T
     * @param callable(self): T $fn
     * @return T
     */
    public function savepoint(string $name, callable $fn): mixed
    {
        $ident = Protocol::validateTableIdentifier($name);
        $this->query("SAVEPOINT {$ident};");
        try {
            $value = $fn($this);
            $this->query("RELEASE SAVEPOINT {$ident};");
            return $value;
        } catch (\Throwable $e) {
            try {
                $this->query("ROLLBACK TO SAVEPOINT {$ident};");
            } catch (\Throwable) {
                $this->poison();
            }
            throw $e;
        }
    }

    public function close(): void
    {
        if (is_resource($this->stream)) {
            if (!$this->poisoned) {
                @fwrite($this->stream, Protocol::encodeFrame(0, Protocol::OP_CLOSE, ''));
            }
            @fclose($this->stream);
        }
        $this->stream = null;
        $this->poisoned = true;
    }

    /**
     * @param resource $stream
     */
    private static function writeAll($stream, string $data): void
    {
        $total = strlen($data);
        $written = 0;
        while ($written < $total) {
            $n = @fwrite($stream, substr($data, $written));
            if ($n === false || $n === 0) {
                $meta = stream_get_meta_data($stream);
                if (!empty($meta['timed_out'])) {
                    throw new HpqlException(504, 'Socket write timed out');
                }
                throw new HpqlException(500, 'Socket write failed');
            }
            $written += $n;
        }
    }

    /**
     * @param resource $stream
     * @return array{0: int, 1: int, 2: string}
     */
    private static function readFrame($stream): array
    {
        $header = self::readExact($stream, Protocol::FRAME_HEADER_LEN);
        /** @var array{len: int, stream_id: int, opcode: int, flags: int}|false $unpacked */
        $unpacked = unpack('Vlen/Vstream_id/Copcode/Cflags', $header);
        if ($unpacked === false) {
            throw new HpqlException(500, 'Malformed HPQL frame header');
        }
        if ($unpacked['len'] > Protocol::MAX_PAYLOAD_LEN) {
            throw new HpqlException(
                413,
                "HPQL frame payload {$unpacked['len']} exceeds limit " . Protocol::MAX_PAYLOAD_LEN,
            );
        }
        $payload = $unpacked['len'] > 0 ? self::readExact($stream, $unpacked['len']) : '';
        return [$unpacked['stream_id'], $unpacked['opcode'], $payload];
    }

    /**
     * @param resource $stream
     */
    private static function readExact($stream, int $len): string
    {
        $buf = '';
        $remaining = $len;
        while ($remaining > 0) {
            $chunk = @fread($stream, min($remaining, self::READ_CHUNK_SIZE));
            if ($chunk === false || $chunk === '') {
                $meta = stream_get_meta_data($stream);
                if (!empty($meta['timed_out'])) {
                    throw new HpqlException(504, 'Socket read timed out');
                }
                throw new HpqlException(500, 'Unexpected EOF from hpqld');
            }
            $buf .= $chunk;
            $remaining -= strlen($chunk);
        }
        return $buf;
    }
}
