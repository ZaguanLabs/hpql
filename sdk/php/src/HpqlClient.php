<?php

declare(strict_types=1);

namespace Hpql;

/**
 * Native PHP 8.2+ client for `hpqld` over Unix sockets, TLS 1.3, and opt-in TCP.
 */
final class HpqlClient
{
    /** @var resource */
    private $stream;
    private int $nextStreamId = 1;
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
        $timeout = $config['timeoutSeconds'] ?? 5.0;
        $flags = STREAM_CLIENT_CONNECT;
        if (!empty($config['persistent'])) {
            $flags |= STREAM_CLIENT_PERSISTENT;
        }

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

        self::writeAll($stream, Protocol::HANDSHAKE_PREAMBLE);
        self::writeAll($stream, Protocol::encodeJsonFrame(0, Protocol::OP_AUTH_REQUEST, [
            'username' => $config['username'],
            'password' => $config['password'],
            'database' => $config['database'] ?? null,
        ]));

        [$opcode, $payload] = self::readFrame($stream);
        if ($opcode === Protocol::OP_ERROR) {
            $err = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
            fclose($stream);
            throw new HpqlException((int) ($err['code'] ?? 500), (string) ($err['message'] ?? 'auth failed'));
        }
        if ($opcode !== Protocol::OP_AUTH_OK) {
            fclose($stream);
            throw new HpqlException(500, "Unexpected auth opcode: {$opcode}");
        }

        $ok = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
        return new self(
            $stream,
            (string) ($ok['server_version'] ?? ''),
            (int) ($ok['session_id'] ?? 0),
            (string) ($ok['database'] ?? 'default'),
        );
    }

    public function ping(): void
    {
        $nonce = "\x01\x02\x03\x04\x05\x06\x07\x08";
        self::writeAll($this->stream, Protocol::encodeFrame(0, Protocol::OP_PING, $nonce));
        [$opcode, $payload] = self::readFrame($this->stream);
        if ($opcode !== Protocol::OP_PONG || $payload !== $nonce) {
            throw new HpqlException(500, 'Invalid Pong response');
        }
    }

    /**
     * Executes an HPQL statement with bound `$params`.
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function query(string $statement, array $params = []): array
    {
        $streamId = $this->nextStreamId++;
        $encodedParams = [];
        foreach ($params as $key => $val) {
            $encodedParams[$key] = Protocol::encodeParam($val);
        }

        self::writeAll($this->stream, Protocol::encodeJsonFrame($streamId, Protocol::OP_QUERY, [
            'tx_id' => 0,
            'statement' => $statement,
            'params' => (object) $encodedParams,
        ]));

        [$opcode, $payload] = self::readFrame($this->stream);
        if ($opcode === Protocol::OP_ERROR) {
            $err = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
            throw new HpqlException((int) ($err['code'] ?? 500), (string) ($err['message'] ?? 'query failed'));
        }
        if ($opcode !== Protocol::OP_RESULT_SET) {
            throw new HpqlException(500, "Unexpected response opcode: {$opcode}");
        }

        $body = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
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

    public function close(): void
    {
        if (is_resource($this->stream)) {
            @fwrite($this->stream, Protocol::encodeFrame(0, Protocol::OP_CLOSE, ''));
            @fclose($this->stream);
        }
    }

    /**
     * @param resource $stream
     */
    private static function writeAll($stream, string $data): void
    {
        $total = strlen($data);
        $written = 0;
        while ($written < $total) {
            $n = fwrite($stream, substr($data, $written));
            if ($n === false || $n === 0) {
                throw new HpqlException(500, 'Socket write failed');
            }
            $written += $n;
        }
    }

    /**
     * @param resource $stream
     * @return array{0: int, 1: string}
     */
    private static function readFrame($stream): array
    {
        $header = self::readExact($stream, Protocol::FRAME_HEADER_LEN);
        /** @var array{len: int, stream_id: int, opcode: int, flags: int} $unpacked */
        $unpacked = unpack('Vlen/Vstream_id/Copcode/Cflags', $header);
        $payload = $unpacked['len'] > 0 ? self::readExact($stream, $unpacked['len']) : '';
        return [$unpacked['opcode'], $payload];
    }

    /**
     * @param resource $stream
     */
    private static function readExact($stream, int $len): string
    {
        $buf = '';
        while (strlen($buf) < $len) {
            $chunk = fread($stream, $len - strlen($buf));
            if ($chunk === false || $chunk === '') {
                throw new HpqlException(500, 'Unexpected EOF from hpqld');
            }
            $buf .= $chunk;
        }
        return $buf;
    }
}
