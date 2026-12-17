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


/**
 * Common permission checks of remote desktop actions.
 */
abstract class CControllerRemoteDesktopGeneral extends CController {

	/**
	 * Host the remote desktop is requested for.
	 */
	protected ?array $host = null;

	/**
	 * Remote desktop modes the current user is allowed to use for the host.
	 */
	protected array $allowed_modes = [];

	/**
	 * Check that the feature is enabled, the host is a computer, and the user is allowed to access the remote desktop
	 * of the host in the requested mode. On success, the host is stored in $this->host.
	 */
	protected function checkRemoteDesktopAccess(string $hostid, string $mode): bool {
		if (!CRemoteDesktopHelper::isEnabled()) {
			return false;
		}

		$db_hosts = API::Host()->get([
			'output' => ['hostid', 'host', 'name'],
			'selectTags' => ['tag', 'value'],
			'hostids' => $hostid
		]);

		if (!$db_hosts) {
			return false;
		}

		$this->allowed_modes = CRemoteDesktopHelper::getAllowedModes($db_hosts[0]);

		if (!in_array($mode, $this->allowed_modes, true)) {
			return false;
		}

		$this->host = $db_hosts[0];

		return true;
	}
}
