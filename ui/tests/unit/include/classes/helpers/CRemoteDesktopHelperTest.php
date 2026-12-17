<?php declare(strict_types = 0);
/*
** Copyright (C) 2001-2026 Zabbix SIA
**
** This program is free software: you can redistribute it and/or modify it under the terms of
** the GNU Affero General Public License as published by the Free Software Foundation, version 3.
**
** This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
** without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
** See the GNU Affero General Public License for more details.
**
** You should have received a copy of the GNU Affero General Public License along with this program.
** If not, see <https://www.gnu.org/licenses/>.
**/


use PHPUnit\Framework\TestCase;

class CRemoteDesktopHelperTest extends TestCase {

	/**
	 * Expected tokens are calculated independently of PHP (Python hmac/base64 modules).
	 */
	public static function dataProviderGenerateToken(): array {
		return [
			[
				[
					'hostid' => '10084',
					'host' => 'pc-01',
					'userid' => '1',
					'username' => 'Admin',
					'mode' => 'view',
					'exp' => 1700000060,
					'nonce' => '00112233445566778899aabbccddeeff'
				],
				's3cr3t',
				'eyJob3N0aWQiOiIxMDA4NCIsImhvc3QiOiJwYy0wMSIsInVzZXJpZCI6IjEiLCJ1c2VybmFtZSI6IkFkbWluIiwibW9kZSI6In'.
				'ZpZXciLCJleHAiOjE3MDAwMDAwNjAsIm5vbmNlIjoiMDAxMTIyMzM0NDU1NjY3Nzg4OTlhYWJiY2NkZGVlZmYifQ'.
				'.Wa2l3y3GO4in4gHlYFtjMlustctbW0IUnQpwfLUY6TQ'
			],
			[
				[
					'hostid' => '10085',
					'host' => 'пк/бух',
					'userid' => '3',
					'username' => 'guest',
					'mode' => 'control',
					'exp' => 1700000001,
					'nonce' => 'ffffffffffffffffffffffffffffffff'
				],
				'another secret',
				'eyJob3N0aWQiOiIxMDA4NSIsImhvc3QiOiLQv9C6L9Cx0YPRhSIsInVzZXJpZCI6IjMiLCJ1c2VybmFtZSI6Imd1ZXN0IiwibW'.
				'9kZSI6ImNvbnRyb2wiLCJleHAiOjE3MDAwMDAwMDEsIm5vbmNlIjoiZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmYifQ'.
				'.tKskpmQaKsPX6gGZ2mFN-j77jgu1A5oa30mOBeY9tmI'
			]
		];
	}

	/**
	 * @dataProvider dataProviderGenerateToken
	 */
	public function testGenerateToken(array $payload, string $secret, string $expected): void {
		$this->assertSame($expected, CRemoteDesktopHelper::generateToken($payload, $secret));
	}

	public function testTokenFormat(): void {
		$secret = 'secret';
		$payload = CRemoteDesktopHelper::createPayload(['hostid' => 10084, 'host' => 'pc-01'],
			['userid' => 1, 'username' => 'Admin'], CRemoteDesktopHelper::MODE_CONTROL, 60, 1700000000
		);
		$token = CRemoteDesktopHelper::generateToken($payload, $secret);

		$this->assertMatchesRegularExpression('/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/', $token);

		[$data, $signature] = explode('.', $token);

		$this->assertSame(
			rtrim(strtr(base64_encode(hash_hmac('sha256', $data, $secret, true)), '+/', '-_'), '='),
			$signature
		);

		$decoded = json_decode(base64_decode(strtr($data, '-_', '+/')), true);

		$this->assertSame(['hostid', 'host', 'userid', 'username', 'mode', 'exp', 'nonce'], array_keys($decoded));
		$this->assertSame('10084', $decoded['hostid']);
		$this->assertSame('pc-01', $decoded['host']);
		$this->assertSame('1', $decoded['userid']);
		$this->assertSame('Admin', $decoded['username']);
		$this->assertSame('control', $decoded['mode']);
		$this->assertSame(1700000060, $decoded['exp']);
		$this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $decoded['nonce']);
	}

	public function testNonceIsUnique(): void {
		$host = ['hostid' => '1', 'host' => 'h'];
		$user = ['userid' => '1', 'username' => 'u'];

		$this->assertNotSame(
			CRemoteDesktopHelper::createPayload($host, $user, 'view', 60)['nonce'],
			CRemoteDesktopHelper::createPayload($host, $user, 'view', 60)['nonce']
		);
	}

	public static function dataProviderBase64UrlEncode(): array {
		return [
			['', ''],
			['f', 'Zg'],
			['fo', 'Zm8'],
			['foo', 'Zm9v'],
			["\xfb\xff\xfe", '-__-']
		];
	}

	/**
	 * @dataProvider dataProviderBase64UrlEncode
	 */
	public function testBase64UrlEncode(string $value, string $expected): void {
		$this->assertSame($expected, CRemoteDesktopHelper::base64UrlEncode($value));
	}

	public static function dataProviderIsModeAllowed(): array {
		return [
			['view', true, PERM_READ, true],
			['view', true, PERM_READ_WRITE, true],
			['view', true, PERM_DENY, false],
			['view', false, PERM_READ_WRITE, false],
			['control', true, PERM_READ_WRITE, true],
			['control', true, PERM_READ, false],
			['control', true, PERM_DENY, false],
			['control', false, PERM_READ_WRITE, false],
			['unknown', true, PERM_READ_WRITE, false]
		];
	}

	/**
	 * @dataProvider dataProviderIsModeAllowed
	 */
	public function testIsModeAllowed(string $mode, bool $role_allowed, int $host_permission, bool $expected): void {
		$this->assertSame($expected, CRemoteDesktopHelper::isModeAllowed($mode, $role_allowed, $host_permission));
	}

	public static function dataProviderIsComputer(): array {
		return [
			[[], false],
			[[['tag' => 'device', 'value' => 'computer']], true],
			[[['tag' => 'os', 'value' => 'windows'], ['tag' => 'device', 'value' => 'computer']], true],
			[[['tag' => 'device', 'value' => 'printer']], false],
			[[['tag' => 'Device', 'value' => 'Computer']], false],
			[[['tag' => 'device', 'value' => '']], false],
			[[['tag' => 'computer', 'value' => 'device']], false]
		];
	}

	/**
	 * @dataProvider dataProviderIsComputer
	 */
	public function testIsComputer(array $tags, bool $expected): void {
		$this->assertSame($expected, CRemoteDesktopHelper::isComputer($tags));
	}

	public function testModeRules(): void {
		$this->assertSame(CRoleHelper::ACTIONS_REMOTE_DESKTOP_VIEW, CRemoteDesktopHelper::getModeRule('view'));
		$this->assertSame(CRoleHelper::ACTIONS_REMOTE_DESKTOP_CONTROL, CRemoteDesktopHelper::getModeRule('control'));
	}

	public function testRoleRulesAvailableForAllUserTypes(): void {
		foreach ([USER_TYPE_ZABBIX_USER, USER_TYPE_ZABBIX_ADMIN, USER_TYPE_SUPER_ADMIN] as $user_type) {
			$rules = CRoleHelper::getActionsByUserType($user_type);

			$this->assertContains(CRoleHelper::ACTIONS_REMOTE_DESKTOP_VIEW, $rules);
			$this->assertContains(CRoleHelper::ACTIONS_REMOTE_DESKTOP_CONTROL, $rules);
		}
	}
}
