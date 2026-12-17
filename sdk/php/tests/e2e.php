<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/HpqlException.php';
require_once __DIR__ . '/../src/Protocol.php';
require_once __DIR__ . '/../src/HpqlClient.php';

use Hpql\HpqlClient;

$socket = getenv('HPQL_TEST_SOCKET') ?: throw new RuntimeException('Set HPQL_TEST_SOCKET');

$client = HpqlClient::connect([
    'socketPath' => $socket,
    'username' => 'root',
    'password' => getenv('HPQL_TEST_PASSWORD') ?: 'sdk-test-password',
    'database' => 'giggin',
]);

$client->ping();
$rows = $client->queryRows(
    'GET users WHERE email = $email SELECT id, name, orders(WHERE status = \'paid\') { id, total_cents };',
    ['email' => 'stig@giggin.es'],
);

if (count($rows) !== 1 || $rows[0]['name'] !== 'Stig') {
    throw new RuntimeException('Unexpected query result: ' . json_encode($rows));
}

$client->close();
echo "PHP SDK E2E test PASSED!\n";
