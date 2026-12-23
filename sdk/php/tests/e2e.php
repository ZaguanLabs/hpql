<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/HpqlBytes.php';
require_once __DIR__ . '/../src/HpqlException.php';
require_once __DIR__ . '/../src/Protocol.php';
require_once __DIR__ . '/../src/HpqlClient.php';

use Hpql\HpqlBytes;
use Hpql\HpqlClient;
use Hpql\Protocol;

$socket = getenv('HPQL_TEST_SOCKET') ?: throw new RuntimeException('Set HPQL_TEST_SOCKET');

$client = HpqlClient::connect([
    'socketPath' => $socket,
    'username' => 'root',
    'password' => getenv('HPQL_TEST_PASSWORD') ?: 'sdk-test-password',
    'database' => 'giggin',
]);

$client->ping();
$health = $client->health(true);
if (($health['ready'] ?? false) !== true || !isset($health['metrics']['max_connections'])) {
    throw new RuntimeException('Unexpected health response: ' . json_encode($health));
}

$encodedBytes = Protocol::encodeParam(new HpqlBytes("\x01\x02\xff"));
if ($encodedBytes !== ['Bytes' => [1, 2, 255]]) {
    throw new RuntimeException('Unexpected HpqlBytes encoding: ' . json_encode($encodedBytes));
}

$rows = $client->queryRows(
    'GET users WHERE email = $email SELECT id, name, orders(WHERE status = \'paid\') { id, total_cents };',
    ['email' => 'stig@giggin.es'],
);

if (count($rows) !== 1 || $rows[0]['name'] !== 'Stig') {
    throw new RuntimeException('Unexpected query result: ' . json_encode($rows));
}

$added = $client->bulkInsert('users', [
    ['id' => 200, 'email' => 'phpbulk@giggin.es', 'name' => 'PHP Bulk'],
]);
if ($added !== 1) {
    throw new RuntimeException("Expected 1 bulk-inserted row, got {$added}");
}

$rolledBack = false;
try {
    $client->transaction(function (HpqlClient $tx): void {
        $tx->query('DELETE users WHERE id = 200;');
        throw new RuntimeException('force rollback');
    });
} catch (RuntimeException $e) {
    $rolledBack = $e->getMessage() === 'force rollback';
}
if (!$rolledBack) {
    throw new RuntimeException('Expected transaction rollback');
}
$stillThere = $client->queryRows('GET users WHERE id = 200 SELECT name;');
if (count($stillThere) !== 1 || $stillThere[0]['name'] !== 'PHP Bulk') {
    throw new RuntimeException('Rollback did not preserve row');
}
$client->query('DELETE users WHERE id = 200;');

$searchReq = [
    'column' => 'embedding',
    'limit' => 1,
    'inputs' => [['id' => 'p', 'vector' => [1, 0, 0]]],
];
$est = $client->estimateSearch('products', $searchReq);
if (($est['rows'] ?? 0) !== 2) {
    throw new RuntimeException('Unexpected estimateSearch: ' . json_encode($est));
}
$sr = $client->search('products', $searchReq);
if (($sr['results'][0]['hits'][0]['id'] ?? null) !== 1) {
    throw new RuntimeException('Unexpected search result: ' . json_encode($sr));
}

$client->close();
echo "PHP SDK E2E test PASSED (health + bulkInsert + transaction + search + nested FK)!\n";
