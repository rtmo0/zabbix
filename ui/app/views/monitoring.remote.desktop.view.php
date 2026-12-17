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
 * @var CView $this
 * @var array $data
 */

$this->includeJsFile('monitoring.remote.desktop.view.js.php');

$mode_labels = [
	CRemoteDesktopHelper::MODE_VIEW => _('View'),
	CRemoteDesktopHelper::MODE_CONTROL => _('Control')
];

$mode_switch = null;

if (count($data['allowed_modes']) > 1) {
	$mode_switch = (new CRadioButtonList('mode', $data['mode']))
		->setId('remote-desktop-mode')
		->setModern();

	foreach ($data['allowed_modes'] as $mode) {
		$mode_switch->addValue($mode_labels[$mode], $mode);
	}
}

$controls = (new CList())
	->addItem($mode_switch)
	->addItem(
		(new CSimpleButton(_('Full screen')))
			->setId('remote-desktop-fullscreen')
			->addClass(ZBX_STYLE_BTN_ALT)
	)
	->addItem($data['mode'] === CRemoteDesktopHelper::MODE_CONTROL
		? (new CSimpleButton(_('Ctrl+Alt+Del')))
			->setId('remote-desktop-cad')
			->addClass(ZBX_STYLE_BTN_ALT)
			->setEnabled(false)
		: null
	)
	->addItem(
		(new CSimpleButton(_('Reconnect')))
			->setId('remote-desktop-reconnect')
			->addClass(ZBX_STYLE_BTN_ALT)
			->setEnabled(false)
	);

(new CHtmlPage())
	->setTitle(_('Remote desktop').': '.$data['host']['name'])
	->setControls(
		(new CTag('nav', true, $controls))->setAttribute('aria-label', _('Content controls'))
	)
	->addItem(
		(new CDiv([
			(new CDiv([
				(new CSpan(_('Mode').': '.$mode_labels[$data['mode']]))->addStyle('margin-right: 20px;'),
				_('Status').': ',
				(new CSpan(_('Connecting...')))
					->setId('remote-desktop-status')
					->setAttribute('role', 'status')
					->setAttribute('aria-live', 'polite')
			]))->addStyle('margin-bottom: 10px;'),
			(new CDiv())
				->setId('remote-desktop-screen')
				->addStyle('width: 100%; height: calc(100vh - 220px); min-height: 300px; background: #000;')
		]))->addClass(ZBX_STYLE_TABLE_FORMS_CONTAINER)
	)
	->show();

(new CScriptTag('view.init('.json_encode([
	'hostid' => $data['host']['hostid'],
	'mode' => $data['mode']
]).');'))
	->setOnDocumentReady()
	->show();
