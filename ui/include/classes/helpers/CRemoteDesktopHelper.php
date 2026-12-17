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
 * Helper for remote desktop (VNC) access to hosts through the remote desktop gateway.
 */
class CRemoteDesktopHelper {

	public const MODE_VIEW = 'view';
	public const MODE_CONTROL = 'control';

	/**
	 * Host tag that marks the host as a computer with remote desktop.
	 */
	public const COMPUTER_TAG = 'device';
	public const COMPUTER_TAG_VALUE = 'computer';

	/**
	 * Get remote desktop configuration from the frontend configuration file.
	 *
	 * @return array
	 */
	public static function getConfig(): array {
		global $REMOTE_DESKTOP;

		return (is_array($REMOTE_DESKTOP) ? $REMOTE_DESKTOP : []) + [
			'gateway_url' => '',
			'token_secret' => '',
			'token_ttl' => 60
		];
	}

	/**
	 * Check whether the remote desktop feature is enabled.
	 */
	public static function isEnabled(): bool {
		$config = self::getConfig();

		return $config['gateway_url'] !== '' && $config['token_secret'] !== '';
	}

	/**
	 * Get list of supported modes.
	 */
	public static function getModes(): array {
		return [self::MODE_VIEW, self::MODE_CONTROL];
	}

	/**
	 * Check whether the host is a computer that supports remote desktop.
	 *
	 * @param array  $tags           Host tags.
	 * @param string $tags[]['tag']
	 * @param string $tags[]['value']
	 */
	public static function isComputer(array $tags): bool {
		foreach ($tags as $tag) {
			if ($tag['tag'] === self::COMPUTER_TAG && $tag['value'] === self::COMPUTER_TAG_VALUE) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Get user role rule required for the mode.
	 */
	public static function getModeRule(string $mode): string {
		return $mode === self::MODE_CONTROL
			? CRoleHelper::ACTIONS_REMOTE_DESKTOP_CONTROL
			: CRoleHelper::ACTIONS_REMOTE_DESKTOP_VIEW;
	}

	/**
	 * Check whether the mode is allowed. View mode needs at least read permission to the host, control mode needs
	 * read-write permission.
	 *
	 * @param string $mode             Requested mode.
	 * @param bool   $role_allowed     Whether the user role allows the mode.
	 * @param int    $host_permission  Permission of the user to the host: PERM_DENY, PERM_READ or PERM_READ_WRITE.
	 */
	public static function isModeAllowed(string $mode, bool $role_allowed, int $host_permission): bool {
		if (!$role_allowed) {
			return false;
		}

		switch ($mode) {
			case self::MODE_VIEW:
				return $host_permission >= PERM_READ;

			case self::MODE_CONTROL:
				return $host_permission >= PERM_READ_WRITE;

			default:
				return false;
		}
	}

	/**
	 * Get remote desktop modes the current user is allowed to use for the host.
	 *
	 * @param array  $host            Host the current user has at least read permission to.
	 * @param string $host['hostid']
	 * @param array  $host['tags']
	 *
	 * @return array  List of CRemoteDesktopHelper::MODE_* values.
	 */
	public static function getAllowedModes(array $host): array {
		if (!self::isEnabled() || !self::isComputer($host['tags'])) {
			return [];
		}

		$role_allowed = [];

		foreach (self::getModes() as $mode) {
			$role_allowed[$mode] = CWebUser::checkAccess(self::getModeRule($mode));
		}

		$host_permission = PERM_READ;

		if ($role_allowed[self::MODE_CONTROL] && API::Host()->get([
					'output' => [],
					'hostids' => $host['hostid'],
					'editable' => true
				])) {
			$host_permission = PERM_READ_WRITE;
		}

		$modes = [];

		foreach (self::getModes() as $mode) {
			if (self::isModeAllowed($mode, $role_allowed[$mode], $host_permission)) {
				$modes[] = $mode;
			}
		}

		return $modes;
	}

	/**
	 * Create token payload.
	 *
	 * @param array  $host
	 * @param string $host['hostid']
	 * @param string $host['host']      Technical name of the host.
	 * @param array  $user
	 * @param string $user['userid']
	 * @param string $user['username']
	 * @param string $mode
	 * @param int    $ttl               Token lifetime in seconds.
	 * @param int    $now               (optional) Current time.
	 *
	 * @return array
	 */
	public static function createPayload(array $host, array $user, string $mode, int $ttl, ?int $now = null): array {
		return [
			'hostid' => (string) $host['hostid'],
			'host' => $host['host'],
			'userid' => (string) $user['userid'],
			'username' => $user['username'],
			'mode' => $mode,
			'exp' => ($now ?? time()) + $ttl,
			'nonce' => bin2hex(random_bytes(16))
		];
	}

	/**
	 * Generate signed token:
	 *   base64url(payload JSON) . '.' . base64url(HMAC-SHA256(first part, secret))
	 *
	 * @param array  $payload
	 * @param string $secret
	 */
	public static function generateToken(array $payload, string $secret): string {
		$data = self::base64UrlEncode(json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));

		return $data.'.'.self::base64UrlEncode(hash_hmac('sha256', $data, $secret, true));
	}

	/**
	 * Encode string to base64url without padding (RFC 4648, section 5).
	 */
	public static function base64UrlEncode(string $value): string {
		return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
	}
}
