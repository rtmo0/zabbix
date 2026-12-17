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
 * Issues a short-lived signed token for connecting to the host remote desktop through the gateway.
 */
class CControllerRemoteDesktopToken extends CControllerRemoteDesktopGeneral {

	protected function init(): void {
		$this->setPostContentType(self::POST_CONTENT_TYPE_JSON);
	}

	protected function checkInput(): bool {
		$fields = [
			'hostid' =>	'required|db hosts.hostid',
			'mode' =>	'required|in '.implode(',', CRemoteDesktopHelper::getModes())
		];

		$ret = $this->validateInput($fields);

		if (!$ret) {
			$this->setResponse(
				new CControllerResponseData(['main_block' => json_encode([
					'error' => [
						'messages' => array_column(get_and_clear_messages(), 'message')
					]
				])])
			);
		}

		return $ret;
	}

	protected function checkPermissions(): bool {
		return $this->checkRemoteDesktopAccess($this->getInput('hostid'), $this->getInput('mode'));
	}

	protected function doAction(): void {
		$config = CRemoteDesktopHelper::getConfig();
		$mode = $this->getInput('mode');

		$payload = CRemoteDesktopHelper::createPayload($this->host, [
			'userid' => CWebUser::$data['userid'],
			'username' => CWebUser::$data['username']
		], $mode, $config['token_ttl']);

		CAudit::logRemoteDesktop(CWebUser::$data['userid'], CWebUser::getIp(), CWebUser::$data['username'],
			$this->host, $mode
		);

		$this->setResponse(new CControllerResponseData(['main_block' => json_encode([
			'token' => CRemoteDesktopHelper::generateToken($payload, $config['token_secret']),
			'url' => $config['gateway_url']
		])]));
	}
}
