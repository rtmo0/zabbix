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
 */
?>

<script>
	const view = new class {

		#hostid;
		#mode;
		#rfb = null;
		#screen;
		#status;
		#cad_button;
		#reconnect_button;

		init({hostid, mode}) {
			this.#hostid = hostid;
			this.#mode = mode;
			this.#screen = document.getElementById('remote-desktop-screen');
			this.#status = document.getElementById('remote-desktop-status');
			this.#cad_button = document.getElementById('remote-desktop-cad');
			this.#reconnect_button = document.getElementById('remote-desktop-reconnect');

			document.getElementById('remote-desktop-fullscreen').addEventListener('click', () => {
				if (this.#screen.requestFullscreen) {
					this.#screen.requestFullscreen();
				}
			});

			if (this.#cad_button !== null) {
				this.#cad_button.addEventListener('click', () => {
					if (this.#rfb !== null) {
						this.#rfb.sendCtrlAltDel();
						this.#rfb.focus();
					}
				});
			}

			this.#reconnect_button.addEventListener('click', () => this.#connect());

			const mode_switch = document.getElementById('remote-desktop-mode');

			if (mode_switch !== null) {
				mode_switch.addEventListener('change', (e) => {
					const url = new Curl('zabbix.php');

					url.setArgument('action', 'remote.desktop.view');
					url.setArgument('hostid', this.#hostid);
					url.setArgument('mode', e.target.value);

					location.href = url.getUrl();
				});
			}

			window.addEventListener('beforeunload', () => this.#disconnect());

			this.#connect();
		}

		#connect() {
			this.#disconnect();
			this.#setConnected(false);
			this.#reconnect_button.disabled = true;
			this.#setStatus(<?= json_encode(_('Requesting access...')) ?>);

			const url = new Curl('zabbix.php');

			url.setArgument('action', 'remote.desktop.token');
			url.setArgument(CSRF_TOKEN_NAME, <?= json_encode(CCsrfTokenHelper::get('remote')) ?>);

			fetch(url.getUrl(), {
				method: 'POST',
				headers: {'Content-Type': 'application/json'},
				body: JSON.stringify({hostid: this.#hostid, mode: this.#mode})
			})
				.then((response) => response.json())
				.then((response) => {
					if ('error' in response) {
						throw {error: response.error};
					}

					return import('./js/vendor/novnc/core/rfb.js')
						.then(({default: RFB}) => this.#open(RFB, response.url, response.token));
				})
				.catch((exception) => {
					let message = <?= json_encode(_('Cannot connect to the remote desktop.')) ?>;

					if (typeof exception === 'object' && 'error' in exception) {
						const messages = exception.error.messages ?? [];

						if (messages.length > 0) {
							message = messages.join(' ');
						}
						else if ('title' in exception.error) {
							message = exception.error.title;
						}
					}
					else {
						console.error(exception);
					}

					this.#setStatus(message);
					this.#reconnect_button.disabled = false;
				});
		}

		#open(RFB, url, token) {
			this.#setStatus(<?= json_encode(_('Connecting...')) ?>);

			const view_only = this.#mode === 'view';
			const ws_url = new URL(url);

			ws_url.hash = '';
			ws_url.searchParams.set('token', token);

			const rfb = new RFB(this.#screen, ws_url.href, {viewOnly: view_only});

			// Reason of the failure of this connection attempt, the "disconnect" event that follows must not hide it.
			let failure = null;

			// noVNC ignores the "viewOnly" constructor option, it must be set as a property.
			rfb.viewOnly = view_only;
			rfb.scaleViewport = true;
			rfb.background = '#000';

			rfb.addEventListener('connect', () => {
				this.#setStatus(<?= json_encode(_('Connected')) ?>);
				this.#setConnected(true);

				if (this.#mode !== 'view') {
					rfb.focus();
				}
			});

			rfb.addEventListener('disconnect', (e) => {
				if (this.#rfb !== rfb) {
					return;
				}

				this.#rfb = null;

				if (failure !== null) {
					this.#setStatus(failure);
				}
				else {
					this.#setStatus(e.detail.clean
						? <?= json_encode(_('Disconnected')) ?>
						: <?= json_encode(_('Connection lost')) ?>
					);
				}

				this.#setConnected(false);
				this.#reconnect_button.disabled = false;
			});

			rfb.addEventListener('securityfailure', (e) => {
				failure = <?= json_encode(_('Authentication failed')) ?>
					+ (e.detail.reason ? ': ' + e.detail.reason : '');
				this.#setStatus(failure);
			});

			rfb.addEventListener('credentialsrequired', () => {
				failure = <?= json_encode(_('Remote desktop requested credentials.')) ?>;
				this.#setStatus(failure);
				rfb.disconnect();
			});

			rfb.addEventListener('desktopname', (e) => {
				this.#screen.title = e.detail.name;
			});

			this.#rfb = rfb;
		}

		#disconnect() {
			if (this.#rfb !== null) {
				const rfb = this.#rfb;

				this.#rfb = null;
				rfb.disconnect();
			}
		}

		#setConnected(connected) {
			if (this.#cad_button !== null) {
				this.#cad_button.disabled = !connected;
			}
		}

		#setStatus(text) {
			this.#status.textContent = text;
		}
	};
</script>
