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

/**
 * Remote desktop actions are opt-in: a role gets them only when they are explicitly allowed, regardless of
 * "actions.default_access".
 */
class CRoleHelperTest extends TestCase {

	public function testOptInActions(): void {
		$this->assertSame([CRoleHelper::ACTIONS_REMOTE_DESKTOP_VIEW, CRoleHelper::ACTIONS_REMOTE_DESKTOP_CONTROL],
			CRoleHelper::getOptInActions()
		);

		$this->assertSame('0', CRoleHelper::getActionDefaultStatus(CRoleHelper::ACTIONS_REMOTE_DESKTOP_VIEW, '1'));
		$this->assertSame('0', CRoleHelper::getActionDefaultStatus(CRoleHelper::ACTIONS_REMOTE_DESKTOP_CONTROL, 1));
		$this->assertSame('1', CRoleHelper::getActionDefaultStatus(CRoleHelper::ACTIONS_EXECUTE_SCRIPTS, '1'));
		$this->assertSame(0, CRoleHelper::getActionDefaultStatus(CRoleHelper::ACTIONS_EXECUTE_SCRIPTS, 0));
	}

	public static function dataProviderStoredRules(): array {
		return [
			'existing role with all actions allowed by default' => [
				['actions.default_access' => '1'],
				['remote_desktop_view' => '0', 'remote_desktop_control' => '0', 'execute_scripts' => '1']
			],
			'existing role with actions denied by default' => [
				['actions.default_access' => '0'],
				['remote_desktop_view' => '0', 'remote_desktop_control' => '0', 'execute_scripts' => '0']
			],
			'explicitly allowed view only' => [
				['actions.default_access' => '1', 'actions.remote_desktop_view' => '1'],
				['remote_desktop_view' => '1', 'remote_desktop_control' => '0', 'execute_scripts' => '1']
			],
			'explicitly allowed control' => [
				['actions.default_access' => '0', 'actions.remote_desktop_view' => '1',
					'actions.remote_desktop_control' => '1'
				],
				['remote_desktop_view' => '1', 'remote_desktop_control' => '1', 'execute_scripts' => '0']
			],
			'no rules stored at all' => [
				[],
				['remote_desktop_view' => '0', 'remote_desktop_control' => '0', 'execute_scripts' => '1']
			]
		];
	}

	/**
	 * role.get must not derive the remote desktop rules from "actions.default_access".
	 *
	 * @dataProvider dataProviderStoredRules
	 */
	public function testRoleGetActions(array $stored_rules, array $expected): void {
		foreach ([USER_TYPE_ZABBIX_USER, USER_TYPE_ZABBIX_ADMIN, USER_TYPE_SUPER_ADMIN] as $type) {
			$actions = self::getActions($stored_rules, $type);

			foreach ($expected as $name => $status) {
				$this->assertSame($status, $actions[$name], $name.' for user type '.$type);
			}
		}
	}

	public static function dataProviderSave(): array {
		return [
			'new role, actions not given' => [
				['actions' => [], 'actions.default_access' => ZBX_ROLE_RULE_ENABLED],
				[],
				[],
				['remote_desktop_view' => '0', 'remote_desktop_control' => '0', 'execute_scripts' => '1']
			],
			'new role, control allowed' => [
				['actions' => [], 'actions.default_access' => ZBX_ROLE_RULE_ENABLED],
				[['name' => 'remote_desktop_control', 'status' => ZBX_ROLE_RULE_ENABLED]],
				['actions.remote_desktop_control' => ZBX_ROLE_RULE_ENABLED],
				['remote_desktop_view' => '0', 'remote_desktop_control' => '1', 'execute_scripts' => '1']
			],
			'existing role, unrelated change keeps remote desktop denied' => [
				self::getOldRules(['actions.default_access' => '1']),
				[['name' => 'execute_scripts', 'status' => ZBX_ROLE_RULE_DISABLED]],
				['actions.execute_scripts' => ZBX_ROLE_RULE_DISABLED],
				['remote_desktop_view' => '0', 'remote_desktop_control' => '0', 'execute_scripts' => '0']
			],
			'existing role, explicitly allowed view and control' => [
				self::getOldRules(['actions.default_access' => '1']),
				[
					['name' => 'remote_desktop_view', 'status' => ZBX_ROLE_RULE_ENABLED],
					['name' => 'remote_desktop_control', 'status' => ZBX_ROLE_RULE_ENABLED]
				],
				[
					'actions.remote_desktop_view' => ZBX_ROLE_RULE_ENABLED,
					'actions.remote_desktop_control' => ZBX_ROLE_RULE_ENABLED
				],
				['remote_desktop_view' => '1', 'remote_desktop_control' => '1', 'execute_scripts' => '1']
			],
			'existing role with allowed control, control revoked' => [
				self::getOldRules(['actions.default_access' => '0', 'actions.remote_desktop_view' => '1',
					'actions.remote_desktop_control' => '1'
				]),
				[['name' => 'remote_desktop_control', 'status' => ZBX_ROLE_RULE_DISABLED]],
				['actions.remote_desktop_view' => '1'],
				['remote_desktop_view' => '1', 'remote_desktop_control' => '0', 'execute_scripts' => '0']
			],
			'existing role with allowed view, default access changed' => [
				self::getOldRules(['actions.default_access' => '1', 'actions.remote_desktop_view' => '1']),
				['default_access' => ZBX_ROLE_RULE_DISABLED],
				['actions.remote_desktop_view' => '1'],
				['remote_desktop_view' => '1', 'remote_desktop_control' => '0']
			]
		];
	}

	/**
	 * Saving a role (role.create, role.update, role editor) stores the remote desktop rules only when they are
	 * allowed, and reading them back gives the same statuses.
	 *
	 * @dataProvider dataProviderSave
	 */
	public function testRoleSaveActions(array $old_rules, array $new_actions, array $expected_stored,
			array $expected): void {
		$new_rules = ['actions' => $new_actions] + $old_rules;

		if (array_key_exists('default_access', $new_actions)) {
			$new_rules['actions'] = [];
			$new_rules['actions.default_access'] = $new_actions['default_access'];
		}

		$method = new ReflectionMethod(CRole::class, 'compileActionsRules');
		$compiled = $method->invoke(null, USER_TYPE_ZABBIX_USER, $old_rules, $new_rules);

		$stored = array_column($compiled, 'value', 'name');

		$this->assertEquals($new_rules['actions.default_access'], $stored['actions.default_access']);

		foreach (CRoleHelper::getOptInActions() as $rule_name) {
			if (array_key_exists($rule_name, $expected_stored)) {
				$this->assertEquals($expected_stored[$rule_name], $stored[$rule_name], $rule_name);
			}
			else {
				$this->assertArrayNotHasKey($rule_name, $stored, $rule_name.' must not be stored');
			}
		}

		$actions = self::getActions(array_map('strval', $stored), USER_TYPE_ZABBIX_USER);

		foreach ($expected as $name => $status) {
			$this->assertSame($status, $actions[$name], $name);
		}
	}

	/**
	 * Rules of an existing role as CRole::update() gets them from role.get.
	 */
	private static function getOldRules(array $stored_rules): array {
		$actions = [];

		foreach (self::getActions($stored_rules, USER_TYPE_ZABBIX_USER) as $name => $status) {
			$actions[] = ['name' => $name, 'status' => $status];
		}

		return [
			'actions' => $actions,
			'actions.default_access' => array_key_exists('actions.default_access', $stored_rules)
				? $stored_rules['actions.default_access']
				: (string) ZBX_ROLE_RULE_ENABLED
		];
	}

	/**
	 * Calls the part of role.get that returns actions rules.
	 *
	 * @return array  Action statuses indexed by action name without "actions." prefix.
	 */
	private static function getActions(array $stored_rules, int $type): array {
		$role = (new ReflectionClass(CRole::class))->newInstanceWithoutConstructor();

		$method = new ReflectionMethod(CRole::class, 'getRelatedActionsRules');
		$result = $method->invoke($role, $stored_rules, ['actions'], $type);

		return array_column($result['actions'], 'status', 'name');
	}
}
