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


class CControllerRemoteDesktopView extends CControllerRemoteDesktopGeneral {

	protected function init(): void {
		$this->disableCsrfValidation();
	}

	protected function checkInput(): bool {
		$fields = [
			'hostid' =>	'required|db hosts.hostid',
			'mode' =>	'in '.implode(',', CRemoteDesktopHelper::getModes())
		];

		$ret = $this->validateInput($fields);

		if (!$ret) {
			$this->setResponse(new CControllerResponseFatal());
		}

		return $ret;
	}

	protected function checkPermissions(): bool {
		return $this->checkRemoteDesktopAccess($this->getInput('hostid'),
			$this->getInput('mode', CRemoteDesktopHelper::MODE_VIEW)
		);
	}

	protected function doAction(): void {
		$response = new CControllerResponseData([
			'host' => $this->host,
			'mode' => $this->getInput('mode', CRemoteDesktopHelper::MODE_VIEW),
			'allowed_modes' => $this->allowed_modes
		]);
		$response->setTitle(_('Remote desktop'));

		$this->setResponse($response);
	}
}
